import { describe, it, expect } from 'vitest';
import {
  filterRouletteItems,
  pickNextRouletteItem,
  RouletteFilters,
} from '../src/components/jellyha-roulette-modal';
import type { MediaItem } from '../src/shared/types';

function makeItem(overrides: Partial<MediaItem>): MediaItem {
  return {
    id: 'id-1',
    name: 'Test Movie',
    type: 'Movie',
    year: 2024,
    runtime_minutes: 100,
    genres: ['Sci-Fi'],
    rating: 7.5,
    poster_url: '/api/jellyha/image/e1/id-1/Primary',
    backdrop_url: '',
    date_added: '2026-12-10T00:00:00Z',
    jellyfin_url: '',
    is_played: false,
    is_favorite: false,
    ...overrides,
  };
}

describe('Movie Night Roulette helpers (Movies-only & Casino filters)', () => {
  const nowMs = Date.parse('2026-12-19T12:00:00Z');
  const catalog: MediaItem[] = [
    makeItem({ id: 'm1', name: 'Short Sci-Fi', year: 2023, runtime_minutes: 85, rating: 8.2, genres: ['Sci-Fi'], is_played: false, is_favorite: true, date_added: '2026-12-15T00:00:00Z' }),
    makeItem({ id: 'm2', name: 'Long Drama', year: 2015, runtime_minutes: 155, rating: 8.8, genres: ['Drama'], is_played: false, date_added: '2025-01-01T00:00:00Z' }),
    makeItem({ id: 'm3', name: 'Watched Comedy', year: 2004, runtime_minutes: 95, rating: 7.1, genres: ['Comedy'], is_played: true, is_favorite: true, date_added: '2024-05-01T00:00:00Z' }),
    makeItem({ id: 'm4', name: 'Classic Action', year: 1994, runtime_minutes: 110, rating: 5.5, genres: ['Action'], is_played: false, date_added: '2024-01-01T00:00:00Z' }),
    makeItem({ id: 's1', type: 'Series', name: 'TV Show Should Be Excluded', year: 2024, runtime_minutes: 45, rating: 9.0, genres: ['Sci-Fi'], is_played: false }),
  ];

  const base: RouletteFilters = {
    unwatchedOnly: true,
    favoritesOnly: false,
    newlyAddedOnly: false,
    maxRuntime: 0,
    minRating: 0,
    genre: '',
    decade: '',
  };

  it('strictly includes Movies only (excludes Series)', () => {
    expect(filterRouletteItems(catalog, base, nowMs).map((i) => i.id)).toEqual(['m1', 'm2', 'm4']);
  });

  it('filters by favoritesOnly, newlyAddedOnly, decade, runtime, rating, and genre', () => {
    expect(
      filterRouletteItems(catalog, { ...base, unwatchedOnly: false, favoritesOnly: true }, nowMs).map((i) => i.id)
    ).toEqual(['m1', 'm3']);

    expect(
      filterRouletteItems(catalog, { ...base, newlyAddedOnly: true }, nowMs).map((i) => i.id)
    ).toEqual(['m1']);

    expect(
      filterRouletteItems(catalog, { ...base, unwatchedOnly: false, decade: '2020s' }, nowMs).map((i) => i.id)
    ).toEqual(['m1']);
    expect(
      filterRouletteItems(catalog, { ...base, unwatchedOnly: false, decade: '2010s' }, nowMs).map((i) => i.id)
    ).toEqual(['m2']);
    expect(
      filterRouletteItems(catalog, { ...base, unwatchedOnly: false, decade: '2000s' }, nowMs).map((i) => i.id)
    ).toEqual(['m3']);
    expect(
      filterRouletteItems(catalog, { ...base, unwatchedOnly: false, decade: '1990s_older' }, nowMs).map((i) => i.id)
    ).toEqual(['m4']);

    expect(
      filterRouletteItems(catalog, { ...base, maxRuntime: 90 }, nowMs).map((i) => i.id)
    ).toEqual(['m1']);
    expect(
      filterRouletteItems(catalog, { ...base, minRating: 8 }, nowMs).map((i) => i.id)
    ).toEqual(['m1', 'm2']);
    expect(
      filterRouletteItems(catalog, { ...base, unwatchedOnly: false, genre: 'Comedy' }, nowMs).map((i) => i.id)
    ).toEqual(['m3']);
  });

  it('cycles without repeating until the pool is exhausted, then resets', () => {
    const pool = [catalog[0], catalog[1]];
    let seen = new Set<string>();

    const first = pickNextRouletteItem(pool, seen, () => 0);
    expect(first.item?.id).toBe('m1');
    seen = first.seenIds;

    const second = pickNextRouletteItem(pool, seen, () => 0);
    expect(second.item?.id).toBe('m2');
    seen = second.seenIds;

    const third = pickNextRouletteItem(pool, seen, () => 0);
    expect(third.item?.id).toBe('m1');
    expect(third.seenIds.size).toBe(1);
  });

  it('returns null gracefully on an empty pool', () => {
    const res = pickNextRouletteItem([], new Set());
    expect(res.item).toBeNull();
    expect(res.seenIds.size).toBe(0);
  });
});
