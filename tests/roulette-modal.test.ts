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
    date_added: '2026-01-01',
    jellyfin_url: '',
    is_played: false,
    ...overrides,
  };
}

describe('Movie Night Roulette helpers', () => {
  const catalog: MediaItem[] = [
    makeItem({ id: 'm1', name: 'Short Sci-Fi', runtime_minutes: 85, rating: 8.2, genres: ['Sci-Fi'], is_played: false }),
    makeItem({ id: 'm2', name: 'Long Drama', runtime_minutes: 155, rating: 8.8, genres: ['Drama'], is_played: false }),
    makeItem({ id: 'm3', name: 'Watched Comedy', runtime_minutes: 95, rating: 7.1, genres: ['Comedy'], is_played: true }),
    makeItem({ id: 'm4', name: 'Low Rated Action', runtime_minutes: 110, rating: 5.5, genres: ['Action'], is_played: false }),
  ];

  it('filters by unwatchedOnly, maxRuntime, minRating, and genre', () => {
    const base: RouletteFilters = { unwatchedOnly: true, maxRuntime: 0, minRating: 0, genre: '' };
    expect(filterRouletteItems(catalog, base).map((i) => i.id)).toEqual(['m1', 'm2', 'm4']);

    expect(
      filterRouletteItems(catalog, { ...base, maxRuntime: 90 }).map((i) => i.id)
    ).toEqual(['m1']);

    expect(
      filterRouletteItems(catalog, { ...base, minRating: 8 }).map((i) => i.id)
    ).toEqual(['m1', 'm2']);

    expect(
      filterRouletteItems(catalog, { unwatchedOnly: false, maxRuntime: 0, minRating: 0, genre: 'Comedy' }).map((i) => i.id)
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

    // Pool exhausted -> resets seen and picks again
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
