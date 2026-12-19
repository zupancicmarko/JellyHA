/**
 * JellyHA Movie Night Roulette ("Surprise Me") Modal
 * Pure client-side random media picker with quick filters and non-repeating reroll.
 */

import { LitElement, html, css, TemplateResult, nothing } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import { MediaItem, PlayTarget } from '../shared/types';
import { localize } from '../shared/localize';
import { isSafeExternalUrl } from '../shared/safe-url';

export interface RouletteFilters {
  unwatchedOnly: boolean;
  maxRuntime: number; // 0 = any, 90, 120
  minRating: number;  // 0 = any, 7, 8
  genre: string;      // '' = any
}

/**
 * Filter library items according to roulette quick-filter criteria.
 */
export function filterRouletteItems(
  items: MediaItem[],
  filters: RouletteFilters
): MediaItem[] {
  return items.filter((item) => {
    if (filters.unwatchedOnly && item.is_played === true) {
      return false;
    }
    if (filters.maxRuntime > 0) {
      const rt = item.runtime_minutes ?? 0;
      if (rt <= 0 || rt > filters.maxRuntime) {
        return false;
      }
    }
    if (filters.minRating > 0) {
      const rating = item.rating ?? item.community_rating ?? 0;
      if (rating < filters.minRating) {
        return false;
      }
    }
    if (filters.genre) {
      if (!item.genres || !item.genres.includes(filters.genre)) {
        return false;
      }
    }
    return true;
  });
}

/**
 * Pick a random item from pool without repeating items in seenIds until exhausted.
 */
export function pickNextRouletteItem(
  pool: MediaItem[],
  seenIds: Set<string>,
  randomFn: () => number = Math.random
): { item: MediaItem | null; seenIds: Set<string> } {
  if (!pool.length) {
    return { item: null, seenIds: new Set() };
  }
  let remaining = pool.filter((i) => !seenIds.has(i.id));
  const nextSeen = new Set(seenIds);
  if (remaining.length === 0) {
    nextSeen.clear();
    remaining = pool;
  }
  const idx = Math.min(remaining.length - 1, Math.floor(randomFn() * remaining.length));
  const picked = remaining[idx];
  nextSeen.add(picked.id);
  return { item: picked, seenIds: nextSeen };
}

@customElement('jellyha-roulette-modal')
export class JellyHARouletteModal extends LitElement {
  @property({ type: String }) lang = 'en';
  @state() private _open = false;
  @state() private _allItems: MediaItem[] = [];
  @state() private _playTargets: PlayTarget[] = [];
  @state() private _filters: RouletteFilters = {
    unwatchedOnly: true,
    maxRuntime: 0,
    minRating: 0,
    genre: '',
  };
  @state() private _currentItem: MediaItem | null = null;
  @state() private _poolSize = 0;
  @state() private _spinning = false;

  private _seenIds = new Set<string>();
  private _spinTimer: number | null = null;
  private _onDetails?: (item: MediaItem) => void;
  private _onPlay?: (item: MediaItem) => void;

  private _handleKeyDown = (e: KeyboardEvent): void => {
    if (e.key === 'Escape' && this._open) {
      this.close();
    }
  };

  public disconnectedCallback(): void {
    super.disconnectedCallback();
    window.removeEventListener('keydown', this._handleKeyDown);
    if (this._open) {
      document.body.style.overflow = '';
    }
  }

  static styles = css`
    :host {
      display: block;
    }
    .backdrop {
      position: fixed;
      inset: 0;
      z-index: 99999;
      background: rgba(0, 0, 0, 0.72);
      backdrop-filter: blur(8px);
      -webkit-backdrop-filter: blur(8px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
      animation: fadeIn 0.18s ease-out;
    }
    @keyframes fadeIn {
      from { opacity: 0; }
      to { opacity: 1; }
    }
    .dialog {
      width: 100%;
      max-width: 520px;
      max-height: 90vh;
      overflow-y: auto;
      background: var(--ha-card-background, var(--card-background-color, #1c1c1e));
      color: var(--primary-text-color, #fff);
      border-radius: 16px;
      border: 1px solid rgba(255, 255, 255, 0.12);
      box-shadow: 0 20px 60px rgba(0, 0, 0, 0.55);
      padding: 20px;
      box-sizing: border-box;
    }
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 14px;
    }
    .title {
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 1.15rem;
      font-weight: 600;
      margin: 0;
    }
    .close-btn {
      background: transparent;
      border: none;
      color: var(--secondary-text-color, #aaa);
      cursor: pointer;
      padding: 6px;
      border-radius: 50%;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .close-btn:hover {
      background: rgba(255, 255, 255, 0.1);
      color: var(--primary-text-color, #fff);
    }
    .filters {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 16px;
      align-items: center;
    }
    .chip {
      border: 1px solid rgba(255, 255, 255, 0.16);
      background: rgba(255, 255, 255, 0.06);
      color: var(--primary-text-color, #fff);
      border-radius: 999px;
      padding: 5px 12px;
      font-size: 0.8rem;
      cursor: pointer;
      transition: background 0.15s, border-color 0.15s;
    }
    .chip.active {
      background: var(--primary-color, #03a9f4);
      border-color: var(--primary-color, #03a9f4);
      color: #fff;
      font-weight: 600;
    }
    .genre-select {
      background: rgba(255, 255, 255, 0.08);
      color: var(--primary-text-color, #fff);
      border: 1px solid rgba(255, 255, 255, 0.16);
      border-radius: 999px;
      padding: 5px 12px;
      font-size: 0.8rem;
      cursor: pointer;
    }
    .genre-select option {
      background: #1c1c1e;
      color: #fff;
    }
    .pool-count {
      font-size: 0.78rem;
      color: var(--secondary-text-color, #999);
      margin-bottom: 12px;
    }
    .result {
      display: flex;
      gap: 16px;
      align-items: flex-start;
      padding: 12px;
      border-radius: 12px;
      background: rgba(255, 255, 255, 0.04);
      border: 1px solid rgba(255, 255, 255, 0.08);
      margin-bottom: 16px;
      transition: opacity 0.15s ease, transform 0.15s ease;
    }
    .result.spinning {
      opacity: 0.45;
      transform: scale(0.98);
    }
    .poster {
      width: 110px;
      aspect-ratio: 2 / 3;
      object-fit: cover;
      border-radius: 8px;
      flex-shrink: 0;
      background: rgba(255, 255, 255, 0.08);
    }
    .meta {
      flex: 1;
      min-width: 0;
    }
    .item-title {
      font-size: 1.05rem;
      font-weight: 600;
      margin: 0 0 6px;
      line-height: 1.25;
    }
    .badges {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      font-size: 0.78rem;
      color: var(--secondary-text-color, #bbb);
      margin-bottom: 8px;
    }
    .overview {
      font-size: 0.84rem;
      line-height: 1.4;
      color: var(--secondary-text-color, #ccc);
      display: -webkit-box;
      -webkit-line-clamp: 4;
      -webkit-box-orient: vertical;
      overflow: hidden;
      margin: 0;
    }
    .empty {
      text-align: center;
      padding: 28px 12px;
      color: var(--secondary-text-color, #aaa);
      font-size: 0.9rem;
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      justify-content: flex-end;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      border: 1px solid rgba(255, 255, 255, 0.16);
      background: rgba(255, 255, 255, 0.08);
      color: var(--primary-text-color, #fff);
      border-radius: 10px;
      padding: 9px 14px;
      font-size: 0.86rem;
      font-weight: 500;
      cursor: pointer;
    }
    .btn:hover {
      background: rgba(255, 255, 255, 0.14);
    }
    .btn.primary {
      background: var(--primary-color, #03a9f4);
      border-color: var(--primary-color, #03a9f4);
      color: #fff;
    }
    .btn:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }
  `;

  public open(
    items: MediaItem[],
    playTargets: PlayTarget[] = [],
    callbacks?: { onDetails?: (item: MediaItem) => void; onPlay?: (item: MediaItem) => void }
  ): void {
    this._allItems = items;
    this._playTargets = playTargets;
    this._onDetails = callbacks?.onDetails;
    this._onPlay = callbacks?.onPlay;
    this._seenIds.clear();
    this._open = true;
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', this._handleKeyDown);
    this._spin();
  }

  public close(): void {
    this._open = false;
    document.body.style.overflow = '';
    window.removeEventListener('keydown', this._handleKeyDown);
    if (this._spinTimer !== null) {
      window.clearTimeout(this._spinTimer);
      this._spinTimer = null;
    }
  }

  private _getAvailableGenres(): string[] {
    const set = new Set<string>();
    for (const item of this._allItems) {
      for (const g of item.genres || []) {
        if (g) set.add(g);
      }
    }
    return Array.from(set).sort((a, b) => a.localeCompare(b));
  }

  private _updateFilters(patch: Partial<RouletteFilters>): void {
    this._filters = { ...this._filters, ...patch };
    this._seenIds.clear();
    this._spin();
  }

  private _spin(): void {
    const pool = filterRouletteItems(this._allItems, this._filters);
    this._poolSize = pool.length;
    const { item, seenIds } = pickNextRouletteItem(pool, this._seenIds);
    this._seenIds = seenIds;
    this._spinning = true;
    this._currentItem = item;
    if (this._spinTimer !== null) {
      window.clearTimeout(this._spinTimer);
    }
    this._spinTimer = window.setTimeout(() => {
      this._spinning = false;
      this._spinTimer = null;
    }, 150);
  }

  private _handleDetails(): void {
    if (!this._currentItem) return;
    const picked = this._currentItem;
    const cb = this._onDetails;
    this.close();
    if (cb) {
      cb(picked);
    } else {
      this.dispatchEvent(
        new CustomEvent('roulette-details', {
          detail: { item: picked },
          bubbles: true,
          composed: true,
        })
      );
    }
  }

  private _handlePlay(): void {
    if (!this._currentItem) return;
    const picked = this._currentItem;
    const cb = this._onPlay;
    this.close();
    if (cb) {
      cb(picked);
    } else {
      this.dispatchEvent(
        new CustomEvent('roulette-play', {
          detail: { item: picked },
          bubbles: true,
          composed: true,
        })
      );
    }
  }

  protected render(): TemplateResult | typeof nothing {
    if (!this._open) return nothing;

    const genres = this._getAvailableGenres();
    const item = this._currentItem;
    const posterSrc =
      item?.poster_url && (item.poster_url.startsWith('/') || isSafeExternalUrl(item.poster_url))
        ? item.poster_url
        : '';
    const rating = item ? (item.rating ?? item.community_rating) : undefined;
    const overview = item ? (item.description || item.overview || '') : '';

    return html`
      <div class="backdrop" @click=${(e: Event) => { if (e.target === e.currentTarget) this.close(); }}>
        <div class="dialog" role="dialog" aria-modal="true" aria-label="${localize(this.lang, 'roulette.title') || 'Surprise Me'}">
          <div class="header">
            <h3 class="title">
              <ha-icon icon="mdi:dice-multiple"></ha-icon>
              <span>${localize(this.lang, 'roulette.title') || 'Surprise Me'}</span>
            </h3>
            <button class="close-btn" @click=${this.close} aria-label="Close">
              <ha-icon icon="mdi:close"></ha-icon>
            </button>
          </div>

          <div class="filters">
            <button
              class="chip ${this._filters.unwatchedOnly ? 'active' : ''}"
              @click=${() => this._updateFilters({ unwatchedOnly: !this._filters.unwatchedOnly })}
            >
              ${localize(this.lang, 'roulette.unwatched') || 'Unwatched'}
            </button>
            <button
              class="chip ${this._filters.maxRuntime === 90 ? 'active' : ''}"
              @click=${() => this._updateFilters({ maxRuntime: this._filters.maxRuntime === 90 ? 0 : 90 })}
            >
              &lt; 90m
            </button>
            <button
              class="chip ${this._filters.maxRuntime === 120 ? 'active' : ''}"
              @click=${() => this._updateFilters({ maxRuntime: this._filters.maxRuntime === 120 ? 0 : 120 })}
            >
              &lt; 120m
            </button>
            <button
              class="chip ${this._filters.minRating === 7 ? 'active' : ''}"
              @click=${() => this._updateFilters({ minRating: this._filters.minRating === 7 ? 0 : 7 })}
            >
              ★ 7+
            </button>
            <button
              class="chip ${this._filters.minRating === 8 ? 'active' : ''}"
              @click=${() => this._updateFilters({ minRating: this._filters.minRating === 8 ? 0 : 8 })}
            >
              ★ 8+
            </button>
            ${genres.length > 0
              ? html`
                  <select
                    class="genre-select"
                    .value=${this._filters.genre}
                    @change=${(e: Event) =>
                      this._updateFilters({ genre: (e.target as HTMLSelectElement).value })}
                  >
                    <option value="">${localize(this.lang, 'roulette.all_genres') || 'All Genres'}</option>
                    ${genres.map((g) => html`<option value=${g}>${g}</option>`)}
                  </select>
                `
              : nothing}
          </div>

          <div class="pool-count">
            ${this._poolSize > 0
              ? `${this._poolSize} ${localize(this.lang, 'roulette.matching') || 'matching items'}`
              : localize(this.lang, 'roulette.no_matches') || 'No items match these filters'}
          </div>

          ${item
            ? html`
                <div class="result ${this._spinning ? 'spinning' : ''}">
                  ${posterSrc
                    ? html`<img class="poster" src=${posterSrc} alt=${item.name} />`
                    : nothing}
                  <div class="meta">
                    <div class="item-title">${item.name}</div>
                    <div class="badges">
                      ${item.year ? html`<span>${item.year}</span>` : nothing}
                      ${item.runtime_minutes ? html`<span>• ${item.runtime_minutes}m</span>` : nothing}
                      ${rating ? html`<span>• ★ ${Number(rating).toFixed(1)}</span>` : nothing}
                      ${item.genres?.length ? html`<span>• ${item.genres.slice(0, 2).join(', ')}</span>` : nothing}
                    </div>
                    ${overview ? html`<p class="overview">${overview}</p>` : nothing}
                  </div>
                </div>
              `
            : html`
                <div class="empty">
                  ${localize(this.lang, 'roulette.empty_hint') || 'Try loosening one of the filters above to find something to watch.'}
                </div>
              `}

          <div class="actions">
            <button class="btn" ?disabled=${this._poolSize === 0} @click=${this._spin}>
              <ha-icon icon="mdi:dice-multiple"></ha-icon>
              <span>${localize(this.lang, 'roulette.reroll') || 'Reroll'}</span>
            </button>
            <button class="btn" ?disabled=${!item} @click=${this._handleDetails}>
              <ha-icon icon="mdi:information-outline"></ha-icon>
              <span>${localize(this.lang, 'roulette.details') || 'Details'}</span>
            </button>
            ${this._playTargets.length > 0
              ? html`
                  <button class="btn primary" ?disabled=${!item} @click=${this._handlePlay}>
                    <ha-icon icon="mdi:play"></ha-icon>
                    <span>${localize(this.lang, 'roulette.play') || 'Play'}</span>
                  </button>
                `
              : nothing}
          </div>
        </div>
      </div>
    `;
  }
}

declare global {
  interface HTMLElementTagNameMap {
    'jellyha-roulette-modal': JellyHARouletteModal;
  }
}

let _globalRouletteModal: JellyHARouletteModal | null = null;

/**
 * Open the Surprise Me roulette modal portaled directly on document.body
 * so it sits above all Home Assistant cards and stacking contexts.
 */
export function showJellyHARouletteModal(params: {
  items: MediaItem[];
  playTargets: PlayTarget[];
  lang?: string;
  onDetails?: (item: MediaItem) => void;
  onPlay?: (item: MediaItem) => void;
}): void {
  if (!_globalRouletteModal || !document.body.contains(_globalRouletteModal)) {
    _globalRouletteModal = document.createElement('jellyha-roulette-modal') as JellyHARouletteModal;
    document.body.appendChild(_globalRouletteModal);
  }
  _globalRouletteModal.lang = params.lang || 'en';
  _globalRouletteModal.open(params.items, params.playTargets, {
    onDetails: params.onDetails,
    onPlay: params.onPlay,
  });
}
