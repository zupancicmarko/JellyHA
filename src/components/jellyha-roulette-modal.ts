/**
 * JellyHA Movie Night Roulette ("Surprise Me") Modal
 * Casino slot-reel experience with decelerating poster spin, preloaded atomic reveal,
 * blurred fanart backdrop, sparkle burst, Web Audio ticks/chime, and mobile haptic feedback.
 */

import { LitElement, html, css, TemplateResult, nothing } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import { MediaItem, PlayTarget } from '../shared/types';
import { localize } from '../shared/localize';
import { isSafeExternalUrl } from '../shared/safe-url';
import { extractDominantColorFromElement } from '../shared/color-utils';

export type RouletteDecade = '' | '2020s' | '2010s' | '2000s' | '1990s_older';

export interface RouletteFilters {
  unwatchedOnly: boolean;
  favoritesOnly: boolean;
  newlyAddedOnly: boolean; // added in last 30 days
  maxRuntime: number;      // 0 = any, 90, 120
  minRating: number;       // 0 = any, 7, 8
  genre: string;           // '' = any
  decade: RouletteDecade;
}

const REEL_ITEM_HEIGHT = 180; // px height of each poster slot in the reel
const MUTE_STORAGE_KEY = 'jellyha_roulette_muted';
const NEWLY_ADDED_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;

/**
 * Filter library items according to roulette quick-filter criteria (Movies only).
 */
export function filterRouletteItems(
  items: MediaItem[],
  filters: RouletteFilters,
  nowMs: number = Date.now()
): MediaItem[] {
  return items.filter((item) => {
    if (item.type !== 'Movie') {
      return false;
    }
    if (filters.unwatchedOnly && item.is_played === true) {
      return false;
    }
    if (filters.favoritesOnly && item.is_favorite !== true) {
      return false;
    }
    if (filters.newlyAddedOnly) {
      const addedTs = item.date_added ? Date.parse(item.date_added) : NaN;
      if (Number.isNaN(addedTs) || nowMs - addedTs > NEWLY_ADDED_WINDOW_MS) {
        return false;
      }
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
    if (filters.decade) {
      const year = item.year ?? 0;
      if (year <= 0) return false;
      if (filters.decade === '2020s' && year < 2020) return false;
      if (filters.decade === '2010s' && (year < 2010 || year > 2019)) return false;
      if (filters.decade === '2000s' && (year < 2000 || year > 2009)) return false;
      if (filters.decade === '1990s_older' && year >= 2000) return false;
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

function safeMediaUrl(url?: string | null): string {
  if (!url) return '';
  if (url.startsWith('/') || isSafeExternalUrl(url)) return url;
  return '';
}

function preloadImage(url: string, timeoutMs = 600): Promise<void> {
  if (!url || typeof Image === 'undefined') return Promise.resolve();
  return new Promise((resolve) => {
    let settled = false;
    const done = () => {
      if (!settled) {
        settled = true;
        resolve();
      }
    };
    const timer = window.setTimeout(done, timeoutMs);
    const img = new Image();
    img.onload = () => {
      window.clearTimeout(timer);
      if (typeof img.decode === 'function') {
        img.decode().catch(() => {}).finally(done);
      } else {
        done();
      }
    };
    img.onerror = () => {
      window.clearTimeout(timer);
      done();
    };
    img.src = url;
  });
}

/** Trigger tactile feedback on both HA Companion App (iOS/Android) and Web Vibration API. */
function fireHaptic(type: 'selection' | 'light' | 'medium' | 'success', vibratePattern?: number | number[]): void {
  try {
    window.dispatchEvent(new CustomEvent('haptic', { detail: type }));
  } catch {
    // ignore
  }
  try {
    if (typeof navigator !== 'undefined' && typeof navigator.vibrate === 'function' && vibratePattern) {
      navigator.vibrate(vibratePattern);
    }
  } catch {
    // ignore
  }
}

@customElement('jellyha-roulette-modal')
export class JellyHARouletteModal extends LitElement {
  @property({ type: String }) lang = 'en';
  @state() private _open = false;
  @state() private _allItems: MediaItem[] = [];
  @state() private _filters: RouletteFilters = {
    unwatchedOnly: true,
    favoritesOnly: false,
    newlyAddedOnly: false,
    maxRuntime: 0,
    minRating: 0,
    genre: '',
    decade: '',
  };
  @state() private _reelItems: MediaItem[] = [];
  @state() private _reelOffset = 0;
  @state() private _reelAnimate = false;
  @state() private _revealedItem: MediaItem | null = null;
  @state() private _poolSize = 0;
  @state() private _spinning = false;
  @state() private _justLanded = false;
  @state() private _accentColor = '';
  @state() private _muted = false;

  private _seenIds = new Set<string>();
  private _timers: number[] = [];
  private _spinSeq = 0;
  private _audioCtx: AudioContext | null = null;
  private _onDetails?: (item: MediaItem) => void;

  constructor() {
    super();
    try {
      this._muted = window.localStorage?.getItem(MUTE_STORAGE_KEY) === 'true';
    } catch {
      this._muted = false;
    }
  }

  private _handleKeyDown = (e: KeyboardEvent): void => {
    if (e.key === 'Escape' && this._open) {
      this.close();
    }
  };

  public disconnectedCallback(): void {
    super.disconnectedCallback();
    this._clearTimers();
    window.removeEventListener('keydown', this._handleKeyDown);
    if (this._open) {
      document.body.style.overflow = '';
    }
  }

  private _clearTimers(): void {
    for (const id of this._timers) {
      window.clearTimeout(id);
    }
    this._timers = [];
  }

  private _schedule(fn: () => void, ms: number): void {
    const id = window.setTimeout(fn, ms);
    this._timers.push(id);
  }

  private _ensureAudioCtx(): AudioContext | null {
    if (this._muted) return null;
    try {
      const Ctx = window.AudioContext || (window as any).webkitAudioContext;
      if (!Ctx) return null;
      if (!this._audioCtx) {
        this._audioCtx = new Ctx();
      }
      if (this._audioCtx.state === 'suspended') {
        this._audioCtx.resume().catch(() => {});
      }
      return this._audioCtx;
    } catch {
      return null;
    }
  }

  private _playTickSound(pitchHz = 620): void {
    const ctx = this._ensureAudioCtx();
    if (!ctx) return;
    try {
      const now = ctx.currentTime;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(pitchHz, now);
      osc.frequency.exponentialRampToValueAtTime(220, now + 0.035);
      gain.gain.setValueAtTime(0.06, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.04);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now);
      osc.stop(now + 0.045);
    } catch {
      // ignore audio errors
    }
  }

  private _playJackpotSound(): void {
    const ctx = this._ensureAudioCtx();
    if (!ctx) return;
    try {
      const now = ctx.currentTime;
      const notes = [523.25, 659.25, 783.99]; // C5 - E5 - G5 warm chord arpeggio
      notes.forEach((freq, i) => {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        const start = now + i * 0.055;
        osc.type = 'sine';
        osc.frequency.setValueAtTime(freq, start);
        gain.gain.setValueAtTime(0.001, start);
        gain.gain.linearRampToValueAtTime(0.08, start + 0.015);
        gain.gain.exponentialRampToValueAtTime(0.001, start + 0.28);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(start);
        osc.stop(start + 0.3);
      });
    } catch {
      // ignore audio errors
    }
  }

  private _toggleMute(): void {
    this._muted = !this._muted;
    fireHaptic('selection', 8);
    try {
      window.localStorage?.setItem(MUTE_STORAGE_KEY, String(this._muted));
    } catch {
      // ignore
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
      background: rgba(0, 0, 0, 0.78);
      backdrop-filter: blur(10px);
      -webkit-backdrop-filter: blur(10px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
      animation: fadeIn 0.2s ease-out;
    }
    @keyframes fadeIn {
      from { opacity: 0; }
      to { opacity: 1; }
    }
    .dialog {
      position: relative;
      width: 100%;
      max-width: 540px;
      max-height: 92vh;
      overflow-y: auto;
      overflow-x: hidden;
      background: var(--ha-card-background, var(--card-background-color, #18181b));
      color: var(--primary-text-color, #fff);
      border-radius: 20px;
      border: 1px solid rgba(255, 255, 255, 0.14);
      box-shadow: 0 24px 70px rgba(0, 0, 0, 0.65);
      padding: 20px;
      box-sizing: border-box;
    }
    .fanart-bg {
      position: absolute;
      inset: 0;
      background-size: cover;
      background-position: center top;
      filter: blur(26px) saturate(1.35) brightness(0.42);
      transform: scale(1.18);
      opacity: 0;
      transition: opacity 0.45s ease;
      pointer-events: none;
      z-index: 0;
    }
    .fanart-bg.visible {
      opacity: 0.75;
    }
    .fanart-scrim {
      position: absolute;
      inset: 0;
      background: linear-gradient(
        180deg,
        rgba(18, 18, 22, 0.45) 0%,
        rgba(18, 18, 22, 0.86) 55%,
        rgba(18, 18, 22, 0.96) 100%
      );
      pointer-events: none;
      z-index: 0;
    }
    .dialog-inner {
      position: relative;
      z-index: 1;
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
    .title ha-icon.spinning-dice {
      animation: diceRoll 0.45s linear infinite;
    }
    @keyframes diceRoll {
      0% { transform: rotate(0deg) scale(1); }
      50% { transform: rotate(180deg) scale(1.15); }
      100% { transform: rotate(360deg) scale(1); }
    }
    .header-actions {
      display: flex;
      align-items: center;
      gap: 6px;
    }
    .icon-btn {
      background: rgba(255, 255, 255, 0.08);
      border: 1px solid rgba(255, 255, 255, 0.14);
      color: var(--primary-text-color, #fff);
      cursor: pointer;
      width: 34px;
      height: 34px;
      border-radius: 50%;
      display: flex;
      align-items: center;
      justify-content: center;
      transition: background 0.15s ease, transform 0.12s ease;
    }
    .icon-btn:hover {
      background: rgba(255, 255, 255, 0.18);
    }
    .icon-btn:active {
      transform: scale(0.92);
    }
    .icon-btn ha-icon {
      --mdc-icon-size: 18px;
    }
    .filters {
      display: flex;
      flex-wrap: wrap;
      gap: 7px;
      margin-bottom: 10px;
      align-items: center;
    }
    .dropdown-row {
      display: flex;
      gap: 8px;
      margin-bottom: 12px;
    }
    .chip {
      border: 1px solid rgba(255, 255, 255, 0.16);
      background: rgba(255, 255, 255, 0.07);
      color: var(--primary-text-color, #fff);
      border-radius: 999px;
      padding: 5px 11px;
      font-size: 0.78rem;
      font-weight: 500;
      cursor: pointer;
      transition: background 0.15s, border-color 0.15s, transform 0.1s;
    }
    .chip:active {
      transform: scale(0.95);
    }
    .chip.active {
      background: var(--primary-color, #03a9f4);
      border-color: var(--primary-color, #03a9f4);
      color: #fff;
      font-weight: 600;
    }
    .filter-select {
      flex: 1;
      min-width: 0;
      background: rgba(255, 255, 255, 0.08);
      color: var(--primary-text-color, #fff);
      border: 1px solid rgba(255, 255, 255, 0.16);
      border-radius: 999px;
      padding: 6px 12px;
      font-size: 0.8rem;
      cursor: pointer;
    }
    .filter-select option {
      background: #1c1c1e;
      color: #fff;
    }
    .pool-count {
      font-size: 0.78rem;
      color: var(--secondary-text-color, #aaa);
      margin-bottom: 12px;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }

    /* Casino Slot Reel Stage */
    .stage {
      position: relative;
      display: flex;
      gap: 16px;
      align-items: center;
      padding: 14px;
      border-radius: 16px;
      background: rgba(255, 255, 255, 0.05);
      border: 1px solid rgba(255, 255, 255, 0.1);
      margin-bottom: 18px;
      min-height: 204px;
      transition: border-color 0.35s ease, box-shadow 0.35s ease;
    }
    .stage.landed {
      border-color: var(--roulette-accent, var(--primary-color, #03a9f4));
      box-shadow: 0 0 28px color-mix(in srgb, var(--roulette-accent, #03a9f4) 32%, transparent);
    }

    .reel-wrapper {
      position: relative;
      width: 120px;
      height: 180px;
      flex-shrink: 0;
      cursor: pointer;
    }
    .reel-viewport {
      position: relative;
      width: 120px;
      height: 180px;
      border-radius: 12px;
      overflow: hidden;
      background: rgba(0, 0, 0, 0.45);
      border: 2px solid rgba(255, 255, 255, 0.14);
      box-shadow: inset 0 8px 16px rgba(0, 0, 0, 0.55), inset 0 -8px 16px rgba(0, 0, 0, 0.55);
      transition: border-color 0.3s ease, box-shadow 0.3s ease, transform 0.25s cubic-bezier(0.22, 1.4, 0.36, 1);
    }
    .stage.landed .reel-viewport {
      border-color: var(--roulette-accent, var(--primary-color, #03a9f4));
      box-shadow: 0 0 18px color-mix(in srgb, var(--roulette-accent, #03a9f4) 55%, transparent);
      animation: jackpotPop 0.36s cubic-bezier(0.22, 1.45, 0.36, 1);
    }
    @keyframes jackpotPop {
      0% { transform: scale(0.95); }
      55% { transform: scale(1.04); }
      100% { transform: scale(1); }
    }
    .reel-strip {
      display: flex;
      flex-direction: column;
      will-change: transform;
    }
    .reel-strip.animating {
      transition: transform 0.72s cubic-bezier(0.14, 1.04, 0.28, 1);
    }
    .reel-slot {
      width: 120px;
      height: 180px;
      flex-shrink: 0;
      position: relative;
    }
    .reel-slot img {
      width: 100%;
      height: 100%;
      object-fit: cover;
      display: block;
    }
    .reel-strip.spinning .reel-slot img {
      filter: blur(1.4px);
    }
    .sheen {
      position: absolute;
      inset: 0;
      background: linear-gradient(
        115deg,
        transparent 25%,
        rgba(255, 255, 255, 0.42) 50%,
        transparent 75%
      );
      transform: translateX(-140%);
      pointer-events: none;
    }
    .stage.landed .sheen {
      animation: sheenSweep 0.65s ease-out forwards;
    }
    @keyframes sheenSweep {
      0% { transform: translateX(-140%); }
      100% { transform: translateX(140%); }
    }

    /* Sparkle particles on jackpot landing */
    .sparkles {
      position: absolute;
      inset: -12px;
      pointer-events: none;
      overflow: visible;
    }
    .spark {
      position: absolute;
      left: 50%;
      top: 50%;
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--spark-color, #ffd54f);
      box-shadow: 0 0 8px var(--spark-color, #ffd54f);
      opacity: 0;
      animation: sparkBurst 0.65s cubic-bezier(0.16, 1, 0.3, 1) forwards;
    }
    @keyframes sparkBurst {
      0% {
        opacity: 1;
        transform: translate(-50%, -50%) scale(0.4);
      }
      70% {
        opacity: 1;
      }
      100% {
        opacity: 0;
        transform: translate(calc(-50% + var(--dx)), calc(-50% + var(--dy))) scale(1.1);
      }
    }

    /* Right side metadata */
    .meta {
      flex: 1;
      min-width: 0;
    }
    .item-title {
      font-size: 1.15rem;
      font-weight: 700;
      margin: 0 0 8px;
      line-height: 1.25;
      cursor: pointer;
      animation: revealUp 0.25s ease-out;
    }
    @keyframes revealUp {
      from { opacity: 0; transform: translateY(6px); }
      to { opacity: 1; transform: translateY(0); }
    }
    .badges {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-bottom: 10px;
      animation: revealUp 0.28s ease-out;
    }
    .meta-pill {
      display: inline-flex;
      align-items: center;
      gap: 3px;
      padding: 3px 8px;
      border-radius: 6px;
      font-size: 0.74rem;
      font-weight: 600;
      background: rgba(255, 255, 255, 0.1);
      color: rgba(255, 255, 255, 0.9);
    }
    .meta-pill.rating {
      background: rgba(255, 193, 7, 0.18);
      color: #ffd54f;
    }
    .overview {
      font-size: 0.83rem;
      line-height: 1.42;
      color: rgba(255, 255, 255, 0.78);
      display: -webkit-box;
      -webkit-line-clamp: 4;
      -webkit-box-orient: vertical;
      overflow: hidden;
      margin: 0;
      animation: revealUp 0.32s ease-out;
    }

    /* Spinning shimmer mask (hides winner until reel lands) */
    .shimmer-box {
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .shimmer-label {
      font-size: 0.95rem;
      font-weight: 600;
      color: var(--roulette-accent, var(--primary-color, #03a9f4));
      letter-spacing: 0.3px;
    }
    .shimmer-line {
      height: 12px;
      border-radius: 6px;
      background: linear-gradient(
        90deg,
        rgba(255, 255, 255, 0.06) 25%,
        rgba(255, 255, 255, 0.18) 50%,
        rgba(255, 255, 255, 0.06) 75%
      );
      background-size: 200% 100%;
      animation: shimmer 0.8s linear infinite;
    }
    @keyframes shimmer {
      0% { background-position: 200% 0; }
      100% { background-position: -200% 0; }
    }

    .empty {
      text-align: center;
      padding: 32px 12px;
      color: var(--secondary-text-color, #aaa);
      font-size: 0.9rem;
      width: 100%;
    }

    /* More-Info-style pill action buttons */
    .actions {
      display: flex;
      gap: 10px;
      justify-content: flex-end;
    }
    .pill-btn {
      flex: 1;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      border: 1px solid rgba(255, 255, 255, 0.18);
      background: rgba(255, 255, 255, 0.1);
      backdrop-filter: blur(8px);
      -webkit-backdrop-filter: blur(8px);
      color: #fff;
      border-radius: 24px;
      padding: 11px 18px;
      font-size: 0.9rem;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.15s ease, transform 0.12s ease, box-shadow 0.2s ease;
    }
    .pill-btn:hover:not(:disabled) {
      background: rgba(255, 255, 255, 0.18);
      transform: translateY(-1px);
    }
    .pill-btn:active:not(:disabled) {
      transform: scale(0.96);
    }
    .pill-btn.primary {
      background: var(--roulette-accent, var(--primary-color, #03a9f4));
      border-color: transparent;
      color: #fff;
      box-shadow: 0 6px 20px color-mix(in srgb, var(--roulette-accent, #03a9f4) 40%, transparent);
    }
    .pill-btn.primary:hover:not(:disabled) {
      filter: brightness(1.1);
    }
    .pill-btn:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }
    .pill-btn ha-icon {
      --mdc-icon-size: 19px;
    }
  `;

  public open(
    items: MediaItem[],
    _playTargets: PlayTarget[] = [],
    callbacks?: { onDetails?: (item: MediaItem) => void; onPlay?: (item: MediaItem) => void }
  ): void {
    this._allItems = items.filter((i) => i.type === 'Movie');
    this._onDetails = callbacks?.onDetails || callbacks?.onPlay;
    this._seenIds.clear();
    this._revealedItem = null;
    this._accentColor = '';
    this._open = true;
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', this._handleKeyDown);
    void this._spin();
  }

  public close(): void {
    this._spinSeq++;
    this._clearTimers();
    this._open = false;
    this._spinning = false;
    this._justLanded = false;
    document.body.style.overflow = '';
    window.removeEventListener('keydown', this._handleKeyDown);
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
    fireHaptic('selection', 8);
    const next = { ...this._filters, ...patch };
    // If enabling Favorites Only and Unwatched Only yields 0 movies, relax Unwatched automatically
    if (patch.favoritesOnly === true && next.unwatchedOnly) {
      if (filterRouletteItems(this._allItems, next).length === 0) {
        next.unwatchedOnly = false;
      }
    }
    this._filters = next;
    this._seenIds.clear();
    void this._spin();
  }

  private _buildDecoys(pool: MediaItem[], winner: MediaItem, count = 5): MediaItem[] {
    const others = pool.filter((i) => i.id !== winner.id);
    const decoys: MediaItem[] = [];
    const source = others.length > 0 ? others : pool;
    for (let i = 0; i < count; i++) {
      decoys.push(source[Math.floor(Math.random() * source.length)]);
    }
    return decoys;
  }

  private async _spin(): Promise<void> {
    const seq = ++this._spinSeq;
    this._clearTimers();

    const pool = filterRouletteItems(this._allItems, this._filters);
    this._poolSize = pool.length;

    if (pool.length === 0) {
      this._spinning = false;
      this._justLanded = false;
      this._revealedItem = null;
      this._reelItems = [];
      this._reelOffset = 0;
      return;
    }

    const { item: winner, seenIds } = pickNextRouletteItem(pool, this._seenIds);
    this._seenIds = seenIds;
    if (!winner) return;

    const decoys = this._buildDecoys(pool, winner, Math.min(5, Math.max(3, pool.length - 1)));
    const strip = [...decoys, winner];

    // Kick off tactile press feedback + start spinning mask immediately
    fireHaptic('light', 14);
    this._spinning = true;
    this._justLanded = false;
    this._revealedItem = null;
    this._reelAnimate = false;
    this._reelItems = strip;
    this._reelOffset = 0;

    // Preload winner poster & backdrop (plus decoys) so reveal is 100% atomic with zero image lag
    const winnerPoster = safeMediaUrl(winner.poster_url);
    const winnerBackdrop = safeMediaUrl(winner.backdrop_url);
    await Promise.all([
      preloadImage(winnerPoster, 650),
      preloadImage(winnerBackdrop, 450),
      ...decoys.slice(0, 3).map((d) => preloadImage(safeMediaUrl(d.poster_url), 250)),
    ]);

    if (seq !== this._spinSeq || !this._open) return;

    // Trigger CSS decelerating vertical reel spin on next animation frame
    await this.updateComplete;
    requestAnimationFrame(() => {
      if (seq !== this._spinSeq || !this._open) return;
      this._reelAnimate = true;
      this._reelOffset = (strip.length - 1) * REEL_ITEM_HEIGHT;

      // Decelerating mechanical ticks (haptics + Web Audio) matching the cubic-bezier curve
      const tickSchedule = [55, 130, 235, 375, 550];
      tickSchedule.forEach((delay, idx) => {
        this._schedule(() => {
          if (seq !== this._spinSeq || !this._open) return;
          fireHaptic('selection', 10);
          this._playTickSound(680 - idx * 55);
        }, delay);
      });

      // Jackpot landing moment — atomic reveal of poster + backdrop + text + sparkles + haptic thump
      this._schedule(() => {
        if (seq !== this._spinSeq || !this._open) return;
        this._spinning = false;
        this._revealedItem = winner;
        this._justLanded = true;
        fireHaptic('success', [25, 35, 50]);
        this._playJackpotSound();
      }, 730);
    });
  }

  private _handleWinnerPosterLoad(e: Event): void {
    const img = e.target as HTMLImageElement;
    try {
      const color = extractDominantColorFromElement(img);
      if (color) {
        this._accentColor = color;
      }
    } catch {
      // ignore CORS/canvas errors
    }
  }

  private _handleOpenDetails(): void {
    if (!this._revealedItem || this._spinning) return;
    fireHaptic('light', 12);
    const picked = this._revealedItem;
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

  protected render(): TemplateResult | typeof nothing {
    if (!this._open) return nothing;

    const genres = this._getAvailableGenres();
    const item = this._revealedItem;
    const rating = item ? (item.rating ?? item.community_rating) : undefined;
    const overview = item ? (item.description || item.overview || '') : '';
    const backdropUrl = item ? safeMediaUrl(item.backdrop_url || item.poster_url) : '';
    const accentStyle = this._accentColor ? `--roulette-accent: ${this._accentColor};` : '';

    const sparkCoords = [
      { dx: '-72px', dy: '-85px', c: '#ffd54f' },
      { dx: '76px', dy: '-78px', c: this._accentColor || '#03a9f4' },
      { dx: '-82px', dy: '12px', c: '#fff176' },
      { dx: '84px', dy: '18px', c: '#ffd54f' },
      { dx: '-58px', dy: '92px', c: this._accentColor || '#03a9f4' },
      { dx: '64px', dy: '88px', c: '#ffd54f' },
      { dx: '0px', dy: '-102px', c: '#ffffff' },
      { dx: '0px', dy: '104px', c: '#fff176' },
    ];

    return html`
      <div
        class="backdrop"
        @click=${(e: Event) => {
          if (e.target === e.currentTarget) this.close();
        }}
      >
        <div
          class="dialog"
          style=${accentStyle}
          role="dialog"
          aria-modal="true"
          aria-label="${localize(this.lang, 'roulette.title') || 'Surprise Me'}"
        >
          <div
            class="fanart-bg ${backdropUrl && !this._spinning ? 'visible' : ''}"
            style=${backdropUrl ? `background-image: url('${backdropUrl}')` : ''}
          ></div>
          <div class="fanart-scrim"></div>

          <div class="dialog-inner">
            <div class="header">
              <h3 class="title">
                <ha-icon
                  icon="mdi:dice-multiple"
                  class=${this._spinning ? 'spinning-dice' : ''}
                ></ha-icon>
                <span>${localize(this.lang, 'roulette.title') || 'Surprise Me'}</span>
              </h3>
              <div class="header-actions">
                <button
                  class="icon-btn"
                  @click=${this._toggleMute}
                  title=${this._muted ? 'Unmute reel sounds' : 'Mute reel sounds'}
                  aria-label=${this._muted ? 'Unmute' : 'Mute'}
                >
                  <ha-icon icon=${this._muted ? 'mdi:volume-off' : 'mdi:volume-high'}></ha-icon>
                </button>
                <button class="icon-btn" @click=${this.close} aria-label="Close">
                  <ha-icon icon="mdi:close"></ha-icon>
                </button>
              </div>
            </div>

            <div class="filters">
              <button
                class="chip ${this._filters.unwatchedOnly ? 'active' : ''}"
                @click=${() => this._updateFilters({ unwatchedOnly: !this._filters.unwatchedOnly })}
              >
                ${localize(this.lang, 'roulette.unwatched') || 'Unwatched'}
              </button>
              <button
                class="chip ${this._filters.favoritesOnly ? 'active' : ''}"
                @click=${() => this._updateFilters({ favoritesOnly: !this._filters.favoritesOnly })}
              >
                ❤️ ${localize(this.lang, 'roulette.favorites') || 'Favorites'}
              </button>
              <button
                class="chip ${this._filters.newlyAddedOnly ? 'active' : ''}"
                @click=${() => this._updateFilters({ newlyAddedOnly: !this._filters.newlyAddedOnly })}
              >
                🆕 ${localize(this.lang, 'roulette.new') || 'New'}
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
            </div>

            <div class="dropdown-row">
              ${genres.length > 0
                ? html`
                    <select
                      class="filter-select"
                      .value=${this._filters.genre}
                      @change=${(e: Event) =>
                        this._updateFilters({ genre: (e.target as HTMLSelectElement).value })}
                    >
                      <option value="">${localize(this.lang, 'roulette.all_genres') || 'All Genres'}</option>
                      ${genres.map((g) => html`<option value=${g}>${g}</option>`)}
                    </select>
                  `
                : nothing}
              <select
                class="filter-select"
                .value=${this._filters.decade}
                @change=${(e: Event) =>
                  this._updateFilters({ decade: (e.target as HTMLSelectElement).value as RouletteDecade })}
              >
                <option value="">${localize(this.lang, 'roulette.all_decades') || 'All Decades'}</option>
                <option value="2020s">2020s</option>
                <option value="2010s">2010s</option>
                <option value="2000s">2000s</option>
                <option value="1990s_older">90s &amp; Older</option>
              </select>
            </div>

            <div class="pool-count">
              <span>
                ${this._poolSize > 0
                  ? `${this._poolSize} ${localize(this.lang, 'roulette.matching_movies') || 'matching movies'}`
                  : localize(this.lang, 'roulette.no_matches') || 'No movies match these filters'}
              </span>
            </div>

            <div class="stage ${this._justLanded && !this._spinning ? 'landed' : ''}">
              ${this._poolSize === 0
                ? html`
                    <div class="empty">
                      ${localize(this.lang, 'roulette.empty_hint') || 'Try loosening one of the filters above to find a movie.'}
                    </div>
                  `
                : html`
                    <div class="reel-wrapper" @click=${this._handleOpenDetails}>
                      <div class="reel-viewport">
                        <div
                          class="reel-strip ${this._reelAnimate ? 'animating' : ''} ${this._spinning ? 'spinning' : ''}"
                          style="transform: translateY(-${this._reelOffset}px);"
                        >
                          ${this._reelItems.map((slotItem, idx) => {
                            const src = safeMediaUrl(slotItem.poster_url);
                            const isWinnerSlot = idx === this._reelItems.length - 1;
                            return html`
                              <div class="reel-slot">
                                ${src
                                  ? html`
                                      <img
                                        src=${src}
                                        alt=${slotItem.name}
                                        @load=${isWinnerSlot ? this._handleWinnerPosterLoad : nothing}
                                      />
                                    `
                                  : nothing}
                              </div>
                            `;
                          })}
                        </div>
                        <div class="sheen"></div>
                      </div>

                      ${this._justLanded && !this._spinning
                        ? html`
                            <div class="sparkles">
                              ${sparkCoords.map(
                                (s) => html`
                                  <span
                                    class="spark"
                                    style="--dx: ${s.dx}; --dy: ${s.dy}; --spark-color: ${s.c};"
                                  ></span>
                                `
                              )}
                            </div>
                          `
                        : nothing}
                    </div>

                    <div class="meta">
                      ${this._spinning || !item
                        ? html`
                            <div class="shimmer-box">
                              <div class="shimmer-label">
                                ${localize(this.lang, 'roulette.spinning') || 'Spinning the reel…'}
                              </div>
                              <div class="shimmer-line" style="width: 85%;"></div>
                              <div class="shimmer-line" style="width: 60%;"></div>
                              <div class="shimmer-line" style="width: 92%;"></div>
                              <div class="shimmer-line" style="width: 72%;"></div>
                            </div>
                          `
                        : html`
                            <div class="item-title" @click=${this._handleOpenDetails}>
                              ${item.name}
                            </div>
                            <div class="badges">
                              ${item.year ? html`<span class="meta-pill">${item.year}</span>` : nothing}
                              ${item.runtime_minutes
                                ? html`<span class="meta-pill">${item.runtime_minutes}m</span>`
                                : nothing}
                              ${rating
                                ? html`<span class="meta-pill rating">★ ${Number(rating).toFixed(1)}</span>`
                                : nothing}
                              ${item.genres?.slice(0, 2).map(
                                (g) => html`<span class="meta-pill">${g}</span>`
                              )}
                            </div>
                            ${overview ? html`<p class="overview">${overview}</p>` : nothing}
                          `}
                    </div>
                  `}
            </div>

            <div class="actions">
              <button
                class="pill-btn"
                ?disabled=${this._poolSize === 0 || this._spinning}
                @click=${() => void this._spin()}
              >
                <ha-icon icon="mdi:dice-multiple"></ha-icon>
                <span>${localize(this.lang, 'roulette.reroll') || 'Spin Again'}</span>
              </button>
              <button
                class="pill-btn primary"
                ?disabled=${!item || this._spinning}
                @click=${this._handleOpenDetails}
              >
                <ha-icon icon="mdi:play"></ha-icon>
                <span>${localize(this.lang, 'roulette.watch') || 'Watch / Details'}</span>
              </button>
            </div>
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
