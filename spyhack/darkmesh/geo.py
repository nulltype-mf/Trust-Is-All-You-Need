"""Offline navigation helpers: no map tiles or GPS service required.

Distances and compass bearings are computed locally from coordinates, so a
person can be told "Water point: 640 m NE" using only pins shared over the mesh.
"""

from __future__ import annotations

import math

EARTH_R = 6_371_000.0
COMPASS = ["N", "NNE", "NE", "ENE", "E", "ESE", "SE", "SSE", "S", "SSW", "SW", "WSW", "W", "WNW", "NW", "NNW"]

PIN_KINDS = {
    "water": "Drinking water",
    "shelter": "Shelter / warm space",
    "medical": "First aid / medical",
    "power": "Charging / power",
    "food": "Food",
    "comms": "Working comms (radio, landline, Wi-Fi)",
    "danger": "Hazard: avoid",
    "meet": "Meeting point",
    "info": "Information",
}


def haversine(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_R * math.asin(math.sqrt(a))


def bearing(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dl = math.radians(lon2 - lon1)
    x = math.sin(dl) * math.cos(p2)
    y = math.cos(p1) * math.sin(p2) - math.sin(p1) * math.cos(p2) * math.cos(dl)
    return (math.degrees(math.atan2(x, y)) + 360) % 360


def compass(deg: float) -> str:
    return COMPASS[int((deg + 11.25) // 22.5) % 16]


def fmt_distance(m: float) -> str:
    return f"{m:.0f} m" if m < 1000 else f"{m / 1000:.1f} km"


def walking_minutes(m: float, speed_kmh: float = 4.5) -> int:
    return max(1, round(m / 1000 / speed_kmh * 60))


def describe(from_lat: float, from_lon: float, to_lat: float, to_lon: float) -> str:
    d = haversine(from_lat, from_lon, to_lat, to_lon)
    b = bearing(from_lat, from_lon, to_lat, to_lon)
    return f"{fmt_distance(d)} {compass(b)} ({b:.0f}°), ~{walking_minutes(d)} min walk"
