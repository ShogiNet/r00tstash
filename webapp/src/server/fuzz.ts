import crypto from 'node:crypto';
import { cellToLatLng, latLngToCell } from 'h3-js';

export interface FuzzedLocation {
  fuzzed_lat: number;
  fuzzed_lon: number;
  fuzz_radius_m: number;
  h3_cell: string;
}

const EARTH_RADIUS_M = 6_371_000;
const MIN_FUZZ_RADIUS_M = 300;
const MAX_FUZZ_RADIUS_M = 500;
const H3_RESOLUTION = 8;

function cryptoUnitFloat(): number {
  const n = crypto.randomBytes(4).readUInt32BE(0);
  return n / 0x1_0000_0000;
}

/**
 * Privacy-first server-side coordinate fuzzing per docs/architecture.md §5.4.5:
 * 1. Snaps raw (lat, lon) into an H3 Resolution-8 cell (~461 m edge length).
 * 2. Applies a cryptographic random radial offset of 300–500 m around the snapped center.
 * 3. Returns ONLY the fuzzed coordinates, fuzz radius (300..500 m), and H3 cell;
 *    raw coordinates are never logged or stored.
 */
export function fuzzCoordinates(rawLat: number, rawLon: number): FuzzedLocation {
  if (
    !Number.isFinite(rawLat) ||
    !Number.isFinite(rawLon) ||
    rawLat < -90 ||
    rawLat > 90 ||
    rawLon < -180 ||
    rawLon > 180
  ) {
    throw new Error('Invalid latitude/longitude coordinates.');
  }

  const h3Cell = latLngToCell(rawLat, rawLon, H3_RESOLUTION);
  const [cellLat, cellLon] = cellToLatLng(h3Cell);

  const fuzzRadiusM =
    MIN_FUZZ_RADIUS_M + Math.floor(cryptoUnitFloat() * (MAX_FUZZ_RADIUS_M - MIN_FUZZ_RADIUS_M + 1));

  // Random offset distance within [300m, fuzzRadiusM] and random bearing [0, 2π)
  const bearingRad = cryptoUnitFloat() * 2 * Math.PI;
  const offsetDistM =
    MIN_FUZZ_RADIUS_M + cryptoUnitFloat() * Math.max(1, fuzzRadiusM - MIN_FUZZ_RADIUS_M);

  const latRad = (cellLat * Math.PI) / 180;
  const dLatRad = (offsetDistM * Math.cos(bearingRad)) / EARTH_RADIUS_M;
  const cosLat = Math.max(Math.cos(latRad), 1e-6);
  const dLonRad = (offsetDistM * Math.sin(bearingRad)) / (EARTH_RADIUS_M * cosLat);

  const fuzzedLat = Math.max(-89.999, Math.min(89.999, cellLat + (dLatRad * 180) / Math.PI));
  let fuzzedLon = cellLon + (dLonRad * 180) / Math.PI;
  if (fuzzedLon > 180) fuzzedLon -= 360;
  if (fuzzedLon < -180) fuzzedLon += 360;

  return {
    fuzzed_lat: Number(fuzzedLat.toFixed(5)),
    fuzzed_lon: Number(fuzzedLon.toFixed(5)),
    fuzz_radius_m: fuzzRadiusM,
    h3_cell: h3Cell,
  };
}

/**
 * Great-circle Haversine distance in meters (used by tests to verify fuzz bounds).
 */
export function haversineDistanceMeters(
  lat1: number,
  lon1: number,
  lat2: number,
  lon2: number
): number {
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return 2 * EARTH_RADIUS_M * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}
