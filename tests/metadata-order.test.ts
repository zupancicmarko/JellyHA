import { describe, it, expect } from 'vitest';
import {
  resolveNowPlayingMetadataItems,
  resolveNowPlayingSessionItems,
  resolveLibraryMetadataItems,
} from '../src/shared/utils';

describe('Reorderable metadata & session item resolvers', () => {
  describe('resolveNowPlayingMetadataItems', () => {
    it('returns default order when no config is provided', () => {
      expect(resolveNowPlayingMetadataItems({})).toEqual(['year', 'runtime', 'rating', 'genres']);
    });

    it('falls back to legacy show_* booleans when metadata_items is absent', () => {
      expect(
        resolveNowPlayingMetadataItems({
          show_year: false,
          show_runtime: true,
          show_ratings: false,
          show_genres: true,
        })
      ).toEqual(['runtime', 'genres']);
    });

    it('respects custom metadata_items order and ignores invalid keys', () => {
      expect(
        resolveNowPlayingMetadataItems({
          metadata_items: ['genres', 'rating', 'year', 'bogus' as any],
          show_year: false, // ignored when metadata_items is set
        })
      ).toEqual(['genres', 'rating', 'year']);
    });

    it('supports an explicit empty metadata_items array', () => {
      expect(resolveNowPlayingMetadataItems({ metadata_items: [] })).toEqual([]);
    });
  });

  describe('resolveNowPlayingSessionItems', () => {
    it('returns default order (user, client) when no config is provided', () => {
      expect(resolveNowPlayingSessionItems({})).toEqual(['user', 'client']);
    });

    it('falls back to legacy show_user / show_device_name / show_client booleans', () => {
      expect(
        resolveNowPlayingSessionItems({
          show_user: true,
          show_device_name: true,
          show_client: false,
        })
      ).toEqual(['user', 'device']);
    });

    it('respects custom session_items order', () => {
      expect(
        resolveNowPlayingSessionItems({
          session_items: ['client', 'user'],
          show_device_name: true,
        })
      ).toEqual(['client', 'user']);
    });

    it('supports an explicit empty session_items array', () => {
      expect(resolveNowPlayingSessionItems({ session_items: [] })).toEqual([]);
    });
  });

  describe('resolveLibraryMetadataItems', () => {
    it('returns default order (year, runtime, rating, genres) when unconfigured', () => {
      expect(resolveLibraryMetadataItems({})).toEqual([
        'year',
        'runtime',
        'rating',
        'genres',
      ]);
    });

    it('falls back to legacy show_* booleans when metadata_items is absent', () => {
      expect(
        resolveLibraryMetadataItems({
          show_year: true,
          show_runtime: false,
          show_date_added: true,
          show_rating: true,
          show_genres: false,
        })
      ).toEqual(['year', 'date_added', 'rating']);
    });

    it('respects custom metadata_items order on Library Card', () => {
      expect(
        resolveLibraryMetadataItems({
          metadata_items: ['rating', 'genres', 'date_added', 'year'],
          show_runtime: true,
        })
      ).toEqual(['rating', 'genres', 'date_added', 'year']);
    });

    it('supports an explicit empty metadata_items array', () => {
      expect(resolveLibraryMetadataItems({ metadata_items: [] })).toEqual([]);
    });
  });
});
