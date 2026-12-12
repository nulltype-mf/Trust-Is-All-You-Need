"""Evidence report for any file a user (or judge) hands us: image, video, document or saved web page.

TruthLens does not guess "real or fake" from pixels: such detectors are fooled by
re-compression and lose the arms race with new generators. Instead it surfaces
the *evidence that travels with the file* and says how much each piece is worth:

* **Declared AI generation:** IPTC ``DigitalSourceType`` = ``trainedAlgorithmicMedia``
  (set by Adobe Firefly, Google, OpenAI and others), or generator text in PNG chunks
  (Stable Diffusion ``parameters``, ComfyUI ``prompt``/``workflow``).
* **Content Credentials (C2PA)** present: JUMBF ``c2pa`` boxes in JPEG APP11, a PNG
  ``caBX`` chunk, or a ``c2pa`` marker in other containers. We detect them; checking
  their certificate chain needs a C2PA validator, which we point to.
* **Capture and edit history:** EXIF camera make and model, capture time, and the
  ``Software`` / XMP ``CreatorTool`` that last wrote the file.
* **Privacy:** embedded GPS coordinates.
* **TruthLens signature:** whether a signed manifest was supplied and what it says.

Every finding states its *confidence*. Metadata can be stripped by every social
platform and forged by anyone, so its **absence proves nothing** and its presence
is a lead to follow, not a verdict. The parser is bounds-checked and total: hostile
files produce findings, never crashes. Nothing is decoded or rendered.
"""

from __future__ import annotations

import hashlib
import re
import struct
import zlib

from ..common.findings import Report

AI_SOURCE_TYPES = {
    "trainedalgorithmicmedia": "created by a generative AI model",
    "compositewithtrainedalgorithmicmedia": "edited with generative AI",
    "algorithmicmedia": "created by software (not a camera)",
    "compositesynthetic": "a composite including synthetic elements",
}
GENERATOR_MARKERS = [  # (bytes to look for, human description)
    (b"Stable Diffusion", "Stable Diffusion"), (b"Midjourney", "Midjourney"), (b"DALL-E", "DALL-E"),
    (b"DALL\xc2\xb7E", "DALL-E"), (b"Adobe Firefly", "Adobe Firefly"), (b"Made with Google AI", "Google AI"),
    (b"Google Imagen", "Google Imagen"), (b"ComfyUI", "ComfyUI"), (b"NovelAI", "NovelAI"),
]
EXIF_TAGS = {0x010F: "make", 0x0110: "model", 0x0131: "software", 0x0132: "modified", 0x013B: "artist",
             0x8298: "copyright", 0x9003: "taken", 0x8769: "_exif_ifd", 0x8825: "_gps_ifd"}
MAX_SCAN = 8 * 1024 * 1024


def _kind(data: bytes, name: str) -> str:
    if data[:3] == b"\xff\xd8\xff":
        return "JPEG image"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG image"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WebP image"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "GIF image"
    if data[4:8] == b"ftyp":
        return "MP4/MOV video" if data[8:12] not in (b"heic", b"heix", b"mif1") else "HEIC image"
    if data[:5] == b"%PDF-":
        return "PDF document"
    head = data[:2048].lstrip().lower()
    if head.startswith(b"<svg") or (head.startswith(b"<?xml") and b"<svg" in head):
        return "SVG image"
    if b"<html" in head or b"<!doctype html" in head:
        return "web page"
    if name.lower().endswith((".txt", ".md")):
        return "text"
    return "unknown file type"


# ------------------------------------------------------------------------ EXIF
def _tiff(buf: bytes) -> dict:
    """Parse the TIFF structure inside EXIF (IFD0, Exif IFD, GPS presence). Bounds-checked."""
    out: dict = {}
    if len(buf) < 8 or buf[:2] not in (b"II", b"MM"):
        return out
    e = "<" if buf[:2] == b"II" else ">"

    def ifd(off: int, depth: int = 0) -> None:
        if depth > 2 or off <= 0 or off + 2 > len(buf):
            return
        (n,) = struct.unpack_from(e + "H", buf, off)
        for i in range(min(n, 200)):
            p = off + 2 + 12 * i
            if p + 12 > len(buf):
                return
            tag, typ, count = struct.unpack_from(e + "HHI", buf, p)
            name = EXIF_TAGS.get(tag)
            if not name:
                continue
            if name.startswith("_"):
                (sub,) = struct.unpack_from(e + "I", buf, p + 8)
                if name == "_gps_ifd":
                    out["gps"] = True
                else:
                    ifd(sub, depth + 1)
            elif typ == 2:  # ASCII
                vo = p + 8 if count <= 4 else struct.unpack_from(e + "I", buf, p + 8)[0]
                raw = buf[vo:vo + min(count, 200)] if 0 <= vo < len(buf) else b""
                val = raw.split(b"\0", 1)[0].decode("utf-8", "replace").strip()
                if val:
                    out[name] = val

    try:
        (first,) = struct.unpack_from(e + "I", buf, 4)
        ifd(first)
    except struct.error:
        pass
    return out


def _jpeg(data: bytes, ev: dict) -> None:
    i = 2
    while i + 4 <= len(data) and data[i] == 0xFF:
        marker = data[i + 1]
        if marker in (0xD9, 0xDA):  # end of image / start of scan
            break
        (length,) = struct.unpack_from(">H", data, i + 2)
        seg = data[i + 4:i + 2 + length]
        if marker == 0xE1 and seg.startswith(b"Exif\0\0"):
            ev["exif"].update(_tiff(seg[6:]))
        elif marker == 0xE1 and seg.startswith(b"http://ns.adobe.com/xap/1.0/\0"):
            ev["xmp"] += seg[29:].decode("utf-8", "replace")
        elif marker == 0xEB and b"jumb" in seg and b"c2pa" in seg:
            ev["c2pa"] = "JPEG APP11 JUMBF box"
        i += 2 + length


def _png(data: bytes, ev: dict) -> None:
    i = 8
    while i + 12 <= len(data):
        (length,) = struct.unpack_from(">I", data, i)
        ctype = data[i + 4:i + 8]
        body = data[i + 8:i + 8 + min(length, MAX_SCAN)]
        if ctype == b"caBX":
            ev["c2pa"] = "PNG caBX chunk"
        elif ctype == b"eXIf":
            ev["exif"].update(_tiff(body))
        elif ctype in (b"tEXt", b"iTXt", b"zTXt"):
            key, _, rest = body.partition(b"\0")
            k = key.decode("latin-1", "replace")
            if ctype == b"zTXt":
                try:
                    rest = zlib.decompressobj().decompress(rest[1:], 200_000)
                except zlib.error:
                    rest = b""
            elif ctype == b"iTXt":
                flag = rest[:1]
                parts = rest[2:].split(b"\0", 2)
                rest = parts[2] if len(parts) == 3 else b""
                if flag == b"\x01":
                    try:
                        rest = zlib.decompressobj().decompress(rest, 200_000)
                    except zlib.error:
                        rest = b""
            text = rest.decode("utf-8", "replace")
            if k == "XML:com.adobe.xmp":
                ev["xmp"] += text
            else:
                ev["text_chunks"][k] = text[:300]
        elif ctype == b"IEND":
            break
        i += 12 + length


def _webp(data: bytes, ev: dict) -> None:
    i = 12
    while i + 8 <= len(data):
        ctype = data[i:i + 4]
        (length,) = struct.unpack_from("<I", data, i + 4)
        body = data[i + 8:i + 8 + length]
        if ctype == b"EXIF":
            ev["exif"].update(_tiff(body[6:] if body.startswith(b"Exif\0\0") else body))
        elif ctype == b"XMP ":
            ev["xmp"] += body.decode("utf-8", "replace")
        i += 8 + length + (length & 1)


def _xmp_value(xmp: str, name: str) -> str | None:
    m = re.search(rf"{name}\s*=\s*\"([^\"]{{1,300}})\"|<{name}>([^<]{{1,300}})</{name}>", xmp)
    return (m.group(1) or m.group(2)).strip() if m else None


# ---------------------------------------------------------------------- report
def inspect_bytes(data: bytes, name: str = "file", manifest_status: str | None = None) -> Report:
    kind = _kind(data, name)
    report = Report(subject=f"Evidence report: {name}")
    sha = hashlib.sha256(data).hexdigest()
    ev: dict = {"exif": {}, "xmp": "", "text_chunks": {}, "c2pa": None}
    try:
        if kind == "JPEG image":
            _jpeg(data, ev)
        elif kind == "PNG image":
            _png(data, ev)
        elif kind == "WebP image":
            _webp(data, ev)
    except (struct.error, IndexError, ValueError):
        report.add("malformed", "low", "The file's structure is damaged",
                   "Parts of the file could not be read. That happens with corrupted downloads and with "
                   "deliberately crafted files; the evidence below may be incomplete.")
    scan = data[:MAX_SCAN] + (data[-MAX_SCAN:] if len(data) > MAX_SCAN else b"")
    if not ev["c2pa"] and b"c2pa" in scan and (b"jumb" in scan or b"cbor" in scan.lower()):
        ev["c2pa"] = "c2pa marker in the file"
    if not ev["xmp"]:
        m = re.search(rb"<x:xmpmeta.{0,200000}?</x:xmpmeta>", scan, re.S)
        if m:
            ev["xmp"] = m.group(0).decode("utf-8", "replace")

    # 1. Declared AI generation (strongest evidence a file can carry about itself)
    dst = _xmp_value(ev["xmp"], "Iptc4xmpExt:DigitalSourceType") or _xmp_value(ev["xmp"], "DigitalSourceType")
    if not dst:
        m = re.search(rb"digitalsourcetype/(\w+)", scan, re.I)
        dst = m.group(1).decode() if m else None
    dst_key = (dst or "").rsplit("/", 1)[-1].lower()
    if dst_key in AI_SOURCE_TYPES:
        report.add("declared-ai", "high", "The file declares it was made with AI",
                   f"Its IPTC DigitalSourceType says it was {AI_SOURCE_TYPES[dst_key]}. Generators such as Adobe "
                   "Firefly and Google's tools write this label. Confidence: high when present, but it is easily "
                   "removed, so its absence on other files means nothing.", dst)
    elif dst_key == "digitalcapture":
        report.add("declared-capture", "info", "The file declares a camera capture",
                   "IPTC DigitalSourceType = digitalCapture. This is a claim by the software that wrote the file, "
                   "not proof.", dst)
    gen_keys = [k for k in ev["text_chunks"] if k.lower() in ("parameters", "prompt", "workflow", "dream",
                                                              "sd-metadata", "invokeai_metadata")]
    if gen_keys:
        k = gen_keys[0]
        report.add("generator-settings", "high", "AI image-generator settings are embedded",
                   f"The PNG carries a '{k}' text block, which Stable Diffusion front-ends and ComfyUI write "
                   "with the prompt and settings used to generate the image.", ev["text_chunks"][k][:160])
    markers = sorted({desc for needle, desc in GENERATOR_MARKERS if needle in scan})
    if markers and not gen_keys and dst_key not in AI_SOURCE_TYPES:
        report.add("generator-name", "medium", "Names an AI generator in its metadata",
                   "The file contains the name of a generative-AI tool. That can mean it was generated or edited "
                   "with it; check the context.", ", ".join(markers))

    # 2. Content Credentials
    if ev["c2pa"]:
        report.add("c2pa-present", "info", "Content Credentials (C2PA) are attached",
                   "This file carries a C2PA manifest: a signed edit history from the camera or editing app. "
                   "TruthLens detects it but does not yet validate C2PA certificate chains. Check it with the "
                   "open-source c2patool or the Content Credentials verify site.", ev["c2pa"])

    # 3. Capture and edit history
    ex = ev["exif"]
    tool = ex.get("software") or _xmp_value(ev["xmp"], "xmp:CreatorTool")
    if ex.get("make") or ex.get("model"):
        when = f", taken {ex['taken']}" if ex.get("taken") else ""
        report.add("camera", "info", "Camera details are recorded",
                   f"EXIF says it came from a {ex.get('make', '')} {ex.get('model', '')}{when}. Useful for checking "
                   "against the story (a 2014 photo of a 2026 event?), but EXIF is trivial to edit.",
                   f"{ex.get('make', '')} {ex.get('model', '')}".strip())
    elif kind.endswith("image"):
        report.add("no-camera", "info", "No camera details",
                   "Social networks and messaging apps strip this, so its absence is normal and proves nothing.")
    if tool:
        report.add("edited-with", "low" if re.search(r"photoshop|gimp|lightroom|snapseed|canva|pixlr|affinity",
                                                     tool, re.I) else "info",
                   f"Last saved by: {tool[:60]}",
                   "The software that last wrote this file. Editing is not evidence of deception (crops and "
                   "exposure fixes are normal), but it means you are not looking at the camera original.", tool[:120])
    if ex.get("gps"):
        report.add("gps", "low", "Contains GPS location",
                   "The exact place it was taken is embedded. Compare it with the claimed location, and remove it "
                   "before sharing your own photos.")

    # 4. Provenance signature
    if manifest_status:
        report.add("signature", "info", f"TruthLens signature: {manifest_status}",
                   "Result of checking the signed manifest supplied with this file.")
    else:
        report.add("unsigned", "info", "No TruthLens signature supplied",
                   "Nothing vouches for who published this file. That is the normal state of most content today, "
                   "so treat its origin as unknown.")

    report.meta.update(kind=kind, size=len(data), sha256=sha, exif=ex,
                       declared_source=dst, text_chunks=list(ev["text_chunks"])[:20], c2pa=ev["c2pa"],
                       next_steps=[
                           "Reverse-image-search it (several engines) to find earlier copies and the original context.",
                           "Compare the capture date and place with the story it is attached to.",
                           "If C2PA credentials are attached, verify them with a C2PA validator.",
                           "Ask the person who shared it where they got it.",
                       ])
    return report


VERDICT_KW = dict(thresholds=(18, 35), labels=("NOTHING ALARMING IN THE FILE ITSELF", "CHECK BEFORE TRUSTING",
                                                "DECLARED AS AI-GENERATED"))


def html_to_text(html: str) -> str:
    """Visible text of a saved web page, with <title> first (used as the headline)."""
    from html.parser import HTMLParser

    class P(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.skip, self.in_title, self.title, self.parts = 0, False, "", []

        def handle_starttag(self, tag, attrs):
            if tag in ("script", "style", "noscript", "svg"):
                self.skip += 1
            elif tag == "title":
                self.in_title = True
            elif tag in ("p", "br", "div", "li", "h1", "h2", "h3", "article", "section", "tr"):
                self.parts.append("\n")

        def handle_endtag(self, tag):
            if tag in ("script", "style", "noscript", "svg") and self.skip:
                self.skip -= 1
            elif tag == "title":
                self.in_title = False

        def handle_data(self, data):
            if self.in_title:
                self.title += data
            elif not self.skip:
                self.parts.append(data)

    p = P()
    p.feed(html)
    body = re.sub(r"[ \t]*\n\s*", "\n", re.sub(r"[ \t]+", " ", "".join(p.parts))).strip()
    return (p.title.strip() + "\n" + body).strip()


def analyze_upload(data: bytes, name: str, manifest: dict | None = None, trust=None) -> dict:
    """One entry point for 'check this file': articles get the manipulation check, media the evidence report."""
    from .credibility import VERDICT_KW as TEXT_KW, analyze_text
    from .provenance import verify_bytes

    kind = _kind(data, name)
    if kind in ("text", "web page") or (kind == "unknown file type" and _looks_like_text(data)):
        text = data.decode("utf-8", "replace")
        if kind == "web page":
            text = html_to_text(text)
        r = analyze_text(text[:200_000])
        return {"mode": "text", "kind": kind, "text": text[:200_000], **r.to_dict(**TEXT_KW)}
    status = verify_bytes(data, manifest, trust).status if manifest else None
    r = inspect_bytes(data, name, status)
    return {"mode": "media", **r.to_dict(**VERDICT_KW)}


def _looks_like_text(data: bytes) -> bool:
    try:
        data[:4096].decode("utf-8")
    except UnicodeDecodeError:
        return False
    return b"\0" not in data[:4096]
