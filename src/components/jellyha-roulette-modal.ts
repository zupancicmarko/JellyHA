/**
 * JellyHA Movie Night Roulette ("Surprise Me") Modal
 * Casino slot-reel experience driven by requestAnimationFrame physics (2.2s–4.8s variable spin)
 * with seamless start from current poster (or mystery '?' card on first open),
 * 100% frame-synced mechanical ticks + final clunk before jackpot chime,
 * shared modal backdrop/surface tokens, mobile haptics, and return-on-close from More Info.
 */

import { LitElement, html, css, unsafeCSS, TemplateResult, nothing } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import { MediaItem, PlayTarget } from '../shared/types';
import { localize } from '../shared/localize';
import { isSafeExternalUrl } from '../shared/safe-url';
import { extractDominantColorFromElement } from '../shared/color-utils';
import {
  MODAL_SCRIM_BACKGROUND,
  MODAL_SCRIM_BLUR,
  MODAL_SURFACE_BACKGROUND,
  MODAL_SURFACE_RADIUS,
  MODAL_SURFACE_BORDER,
  MODAL_SURFACE_SHADOW,
} from '../styles/modal-tokens';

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

type ReelSlot =
  | { kind: 'mystery' }
  | { kind: 'movie'; item: MediaItem };

const REEL_ITEM_HEIGHT = 270; // px height of each large poster slot (180x270, 2:3 aspect)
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

function preloadImage(url: string, timeoutMs = 700): Promise<void> {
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
  @state() private _suspended = false;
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
  @state() private _reelSlots: ReelSlot[] = [{ kind: 'mystery' }];
  @state() private _revealedItem: MediaItem | null = null;
  @state() private _hasSpun = false;
  @state() private _spinCount = 0;
  @state() private _poolSize = 0;
  @state() private _spinning = false;
  @state() private _justLanded = false;
  @state() private _haloColor = '';
  @state() private _muted = false;

  private _seenIds = new Set<string>();
  private _rafId: number | null = null;
  private _chimeTimer: number | null = null;
  private _spinSeq = 0;
  private _activeAnimSeq = 0;
  private _currentOffset = 0;
  private _audioCtx: AudioContext | null = null;
  private _onDetails?: (item: MediaItem) => void;

  private _applyStripTransform(offset: number): void {
    this._currentOffset = offset;
    const stripEl = this.renderRoot?.querySelector('.reel-strip') as HTMLElement | null;
    if (stripEl) {
      stripEl.style.transform = `translate3d(0, -${offset}px, 0)`;
    }
  }

  constructor() {
    super();
    try {
      this._muted = window.localStorage?.getItem(MUTE_STORAGE_KEY) === 'true';
    } catch {
      this._muted = false;
    }
  }

  private _handleKeyDown = (e: KeyboardEvent): void => {
    if (e.key === 'Escape' && this._open && !this._suspended) {
      this.close();
    }
  };

  public disconnectedCallback(): void {
    super.disconnectedCallback();
    this._stopAnim();
    window.removeEventListener('keydown', this._handleKeyDown);
    if (this._open) {
      document.body.style.overflow = '';
    }
  }

  private _stopAnim(): void {
    if (this._rafId !== null) {
      window.cancelAnimationFrame(this._rafId);
      this._rafId = null;
    }
    if (this._chimeTimer !== null) {
      window.clearTimeout(this._chimeTimer);
      this._chimeTimer = null;
    }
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

  /**
   * Synchronously unlock AudioContext inside a direct user tap/click gesture
   * so mobile browsers (Android Chrome / iOS Safari) play sound from tick #1.
   */
  private _unlockAudio(): void {
    const ctx = this._ensureAudioCtx();
    if (!ctx) return;
    try {
      const buf = ctx.createBuffer(1, 1, 22050);
      const src = ctx.createBufferSource();
      src.buffer = buf;
      src.connect(ctx.destination);
      src.start(0);
    } catch {
      // ignore
    }
  }

  private _playTickSound(progress: number): void {
    const ctx = this._ensureAudioCtx();
    if (!ctx) return;
    try {
      const now = ctx.currentTime;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      const startFreq = 760 - progress * 300;
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(startFreq, now);
      osc.frequency.exponentialRampToValueAtTime(160, now + 0.03);
      gain.gain.setValueAtTime(0.07, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.035);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now);
      osc.stop(now + 0.04);
    } catch {
      // ignore
    }
  }

  private _playLockSound(): void {
    const ctx = this._ensureAudioCtx();
    if (!ctx) return;
    try {
      const now = ctx.currentTime;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      // Deeper mechanical reel stop "clunk" when the winning poster locks into place
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(340, now);
      osc.frequency.exponentialRampToValueAtTime(95, now + 0.055);
      gain.gain.setValueAtTime(0.11, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.065);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now);
      osc.stop(now + 0.07);
    } catch {
      // ignore
    }
  }

  private _playJackpotSound(): void {
    const ctx = this._ensureAudioCtx();
    if (!ctx) return;
    try {
      const now = ctx.currentTime;
      const notes = [523.25, 659.25, 783.99, 1046.5];
      notes.forEach((freq, i) => {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        const start = now + i * 0.055;
        osc.type = 'sine';
        osc.frequency.setValueAtTime(freq, start);
        gain.gain.setValueAtTime(0.001, start);
        gain.gain.linearRampToValueAtTime(0.075, start + 0.014);
        gain.gain.exponentialRampToValueAtTime(0.001, start + 0.32);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(start);
        osc.stop(start + 0.34);
      });
    } catch {
      // ignore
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
      background: ${unsafeCSS(MODAL_SCRIM_BACKGROUND)};
      backdrop-filter: ${unsafeCSS(MODAL_SCRIM_BLUR)};
      -webkit-backdrop-filter: ${unsafeCSS(MODAL_SCRIM_BLUR)};
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 12px;
      animation: fadeIn 0.2s ease-out;
    }
    @keyframes fadeIn {
      from { opacity: 0; }
      to { opacity: 1; }
    }
    .dialog {
      position: relative;
      width: 100%;
      max-width: 460px;
      max-height: 94vh;
      overflow-y: auto;
      overflow-x: hidden;
      scrollbar-width: none;
      background: ${unsafeCSS(MODAL_SURFACE_BACKGROUND)};
      color: var(--primary-text-color, #fff);
      border-radius: ${unsafeCSS(MODAL_SURFACE_RADIUS)};
      border: ${unsafeCSS(MODAL_SURFACE_BORDER)};
      box-shadow: ${unsafeCSS(MODAL_SURFACE_SHADOW)};
      padding: 16px 18px 18px;
      box-sizing: border-box;
    }
    .dialog::-webkit-scrollbar {
      display: none;
    }

    /* Full visible movie fanart backdrop */
    .fanart-bg {
      position: absolute;
      inset: 0;
      background-size: cover;
      background-position: center 22%;
      opacity: 0;
      transform: scale(1.04);
      transition: opacity 0.55s ease, transform 0.7s ease;
      pointer-events: none;
      z-index: 0;
    }
    .fanart-bg.visible {
      opacity: 0.6;
      transform: scale(1);
    }
    .fanart-scrim {
      position: absolute;
      inset: 0;
      background: radial-gradient(
        ellipse at 50% 42%,
        rgba(20, 22, 31, 0.22) 0%,
        rgba(20, 22, 31, 0.68) 65%,
        rgba(20, 22, 31, 0.9) 100%
      );
      pointer-events: none;
      z-index: 0;
    }
    .dialog-inner {
      position: relative;
      z-index: 1;
    }

    /* Header */
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 12px;
    }
    .title {
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 1.08rem;
      font-weight: 700;
      margin: 0;
      letter-spacing: 0.3px;
      background: linear-gradient(90deg, #fff6d6 0%, #f5c85c 100%);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
    }
    .title ha-icon {
      color: #f5c85c;
      --mdc-icon-size: 22px;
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
    .action-btn {
      display: flex;
      align-items: center;
      justify-content: center;
      width: 34px;
      height: 34px;
      border-radius: 50%;
      border: 1px solid rgba(255, 255, 255, 0.16);
      cursor: pointer;
      background: rgba(255, 255, 255, 0.08);
      color: #d0d4e0;
      transition: all 0.2s ease;
      padding: 0;
    }
    .action-btn:hover {
      background: rgba(255, 255, 255, 0.2);
      color: #ffffff;
      border-color: rgba(255, 255, 255, 0.35);
      transform: translateY(-1px);
    }
    .action-btn:active {
      transform: scale(0.92);
    }
    .action-btn ha-icon {
      --mdc-icon-size: 18px;
    }
    .action-btn.favorite-btn.active {
      color: #ff5252;
      border-color: #ff5252;
      background: rgba(255, 82, 82, 0.2);
    }

    /* Compact Filter Bar — single row, fits S23 (~360px) cleanly without wrapping */
    .filters {
      display: flex;
      flex-wrap: nowrap;
      justify-content: space-between;
      width: 100%;
      gap: 5px;
      margin-bottom: 8px;
      align-items: center;
    }
    .chip {
      flex: 1 1 auto;
      min-width: 0;
      text-align: center;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      border: 1px solid rgba(255, 255, 255, 0.16);
      background: rgba(255, 255, 255, 0.07);
      color: rgba(255, 255, 255, 0.88);
      border-radius: 999px;
      padding: 6px 6px;
      font-size: 0.72rem;
      font-weight: 500;
      cursor: pointer;
      transition: all 0.15s ease;
    }
    .chip.unwatched-chip {
      flex: 1.4 1 52px;
    }
    .filters .favorite-btn {
      flex: 0 0 30px;
      width: 30px;
      height: 30px;
    }
    @media (max-width: 420px) {
      .dialog {
        padding: 14px 12px 16px;
      }
      .filters {
        gap: 4px;
      }
      .chip {
        padding: 5px 4px;
        font-size: 0.68rem;
      }
      .filters .favorite-btn {
        flex: 0 0 28px;
        width: 28px;
        height: 28px;
      }
      .filters .favorite-btn ha-icon {
        --mdc-icon-size: 15px;
      }
    }
    .chip:active {
      transform: scale(0.94);
    }
    .chip.active {
      background: rgba(245, 200, 92, 0.2);
      border-color: rgba(245, 200, 92, 0.65);
      color: #ffe082;
      font-weight: 600;
    }
    .dropdown-row {
      display: flex;
      gap: 8px;
      margin-bottom: 10px;
    }
    .filter-select {
      flex: 1;
      min-width: 0;
      background: rgba(255, 255, 255, 0.08);
      color: var(--primary-text-color, #fff);
      border: 1px solid rgba(255, 255, 255, 0.15);
      border-radius: 999px;
      padding: 5px 11px;
      font-size: 0.78rem;
      cursor: pointer;
    }
    .filter-select option {
      background: #1c1c1e;
      color: #fff;
    }

    /* Casino Slot Machine Stage — fixed min-height so empty filter state never shrinks modal */
    .casino-stage {
      position: relative;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: flex-start;
      min-height: 432px;
      padding: 20px 12px 14px;
      margin-bottom: 14px;
      border-radius: 18px;
      overflow: hidden;
      background: radial-gradient(circle at 50% 48%, rgba(245, 200, 92, 0.09) 0%, rgba(18, 16, 14, 0.44) 76%);
      border: 1px solid rgba(212, 175, 55, 0.24);
      box-shadow: inset 0 0 24px rgba(0, 0, 0, 0.5);
      transition: border-color 0.35s ease, box-shadow 0.35s ease;
      box-sizing: border-box;
    }
    .casino-stage::before,
    .casino-stage::after {
      content: '';
      position: absolute;
      bottom: -35%;
      width: 140%;
      height: 155%;
      pointer-events: none;
      z-index: 0;
      will-change: transform, opacity;
      filter: blur(18px);
    }
    .casino-stage::before {
      left: -38%;
      transform-origin: 30% 100%;
      background: conic-gradient(
        from -16deg at 30% 100%,
        transparent 0deg,
        rgba(255, 215, 90, 0.14) 16deg,
        rgba(255, 232, 140, 0.08) 24deg,
        transparent 38deg
      );
      animation: spotlightLeft 11s ease-in-out infinite alternate;
    }
    .casino-stage::after {
      right: -38%;
      transform-origin: 70% 100%;
      background: conic-gradient(
        from -22deg at 70% 100%,
        transparent 0deg,
        rgba(245, 195, 75, 0.12) 15deg,
        rgba(255, 224, 120, 0.07) 24deg,
        transparent 38deg
      );
      animation: spotlightRight 13s ease-in-out infinite alternate;
    }
    .casino-stage > * {
      position: relative;
      z-index: 1;
    }
    @keyframes spotlightLeft {
      0% {
        transform: rotate(-14deg);
        opacity: 0.72;
      }
      50% {
        transform: rotate(10deg);
        opacity: 1;
      }
      100% {
        transform: rotate(22deg);
        opacity: 0.78;
      }
    }
    @keyframes spotlightRight {
      0% {
        transform: rotate(14deg);
        opacity: 0.78;
      }
      50% {
        transform: rotate(-10deg);
        opacity: 1;
      }
      100% {
        transform: rotate(-22deg);
        opacity: 0.72;
      }
    }
    .casino-stage.landed {
      border-color: rgba(245, 200, 92, 0.72);
      box-shadow:
        inset 0 0 24px rgba(0, 0, 0, 0.45),
        0 0 32px color-mix(in srgb, var(--cinema-halo, #f5c85c) 38%, transparent);
    }

    .marquee-lights {
      display: flex;
      gap: 10px;
      margin-bottom: 10px;
    }
    .bulb {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: rgba(245, 200, 92, 0.32);
      transition: background 0.2s, box-shadow 0.2s;
    }
    .casino-stage.spinning .bulb:nth-child(odd) {
      animation: bulbChase 0.32s ease-in-out infinite alternate;
    }
    .casino-stage.spinning .bulb:nth-child(even) {
      animation: bulbChase 0.32s ease-in-out 0.16s infinite alternate;
    }
    .casino-stage.landed .bulb {
      background: #ffd54f;
      box-shadow: 0 0 8px #ffd54f;
      animation: victoryFlash 0.34s ease-in-out 1;
    }
    @keyframes bulbChase {
      from { background: rgba(245, 200, 92, 0.22); box-shadow: none; }
      to { background: #ffd54f; box-shadow: 0 0 8px #ffd54f; }
    }
    @keyframes victoryFlash {
      0%, 100% { background: #ffd54f; box-shadow: 0 0 8px #ffd54f; transform: scale(1); }
      50% { background: #ffffff; box-shadow: 0 0 14px #fff3b0, 0 0 6px #ffffff; transform: scale(1.3); }
    }

    .reel-housing {
      position: relative;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 10px;
    }
    .pointer {
      color: rgba(245, 200, 92, 0.78);
      font-size: 1.15rem;
      line-height: 1;
      user-select: none;
      text-shadow: 0 0 10px rgba(245, 200, 92, 0.45);
      transition: transform 0.25s ease, color 0.25s ease;
    }
    .casino-stage.landed .pointer {
      color: #ffd54f;
      transform: scale(1.22);
    }

    .reel-wrapper {
      position: relative;
      width: 180px;
      height: 270px;
      cursor: pointer;
      transition: transform 0.1s ease;
      -webkit-tap-highlight-color: transparent;
    }
    .reel-wrapper:active {
      transform: scale(0.96);
    }
    .reel-viewport {
      position: relative;
      width: 180px;
      height: 270px;
      border-radius: 14px;
      overflow: hidden;
      background: #0b0b0e;
      border: 2px solid rgba(212, 175, 55, 0.42);
      box-shadow:
        inset 0 14px 22px rgba(0, 0, 0, 0.65),
        inset 0 -14px 22px rgba(0, 0, 0, 0.65),
        0 10px 26px rgba(0, 0, 0, 0.6);
      transition: border-color 0.3s ease, box-shadow 0.3s ease;
    }
    .casino-stage.landed .reel-viewport {
      border-color: #f5c85c;
      box-shadow:
        0 0 28px color-mix(in srgb, var(--cinema-halo, #f5c85c) 55%, transparent),
        0 12px 30px rgba(0, 0, 0, 0.7);
    }
    .reel-strip {
      display: flex;
      flex-direction: column;
      will-change: transform;
      backface-visibility: hidden;
      -webkit-backface-visibility: hidden;
    }
    .reel-slot {
      width: 180px;
      height: 270px;
      flex-shrink: 0;
    }
    .reel-slot img {
      width: 100%;
      height: 100%;
      object-fit: cover;
      display: block;
    }

    /* Mysterious '?' initial card */
    .mystery-card {
      width: 100%;
      height: 100%;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      background:
        radial-gradient(circle at 50% 42%, rgba(245, 200, 92, 0.22) 0%, rgba(20, 18, 28, 0.96) 70%);
      position: relative;
      box-sizing: border-box;
      padding: 16px;
    }
    .mystery-card::before {
      content: '';
      position: absolute;
      inset: 10px;
      border-radius: 10px;
      border: 1px dashed rgba(245, 200, 92, 0.38);
      pointer-events: none;
    }
    .mystery-mark {
      font-size: 5.5rem;
      font-weight: 800;
      line-height: 1;
      background: linear-gradient(180deg, #fff5cc 0%, #f5c85c 55%, #b8861f 100%);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      filter: drop-shadow(0 6px 18px rgba(245, 200, 92, 0.45));
      animation: mysteryFloat 2.4s ease-in-out infinite;
      user-select: none;
    }
    @keyframes mysteryFloat {
      0%, 100% { transform: translateY(0px) scale(1); }
      50% { transform: translateY(-6px) scale(1.05); }
    }

    .sheen {
      position: absolute;
      inset: 0;
      background: linear-gradient(
        115deg,
        transparent 25%,
        rgba(255, 244, 200, 0.45) 50%,
        transparent 75%
      );
      transform: translateX(-140%);
      pointer-events: none;
      z-index: 3;
    }
    /* GPU-composited high-speed vertical motion-blur streaks & cylindrical drum vignette */
    .speed-fx {
      position: absolute;
      inset: 0;
      pointer-events: none;
      opacity: 0;
      transition: opacity 0.2s ease;
      z-index: 2;
      overflow: hidden;
      background:
        linear-gradient(
          180deg,
          rgba(0, 0, 0, 0.7) 0%,
          rgba(0, 0, 0, 0.14) 20%,
          rgba(255, 248, 220, 0.08) 50%,
          rgba(0, 0, 0, 0.14) 80%,
          rgba(0, 0, 0, 0.7) 100%
        );
    }
    .speed-fx::before,
    .speed-fx::after {
      content: '';
      position: absolute;
      inset: -180px 0 0 0;
      will-change: transform;
      mix-blend-mode: screen;
    }
    .speed-fx::before {
      background-image:
        repeating-linear-gradient(
          90deg,
          transparent 0px,
          transparent 8px,
          rgba(255, 255, 255, 0.26) 9px,
          rgba(255, 255, 255, 0.26) 11px,
          transparent 12px,
          transparent 23px,
          rgba(255, 224, 130, 0.24) 24px,
          rgba(255, 224, 130, 0.24) 26px,
          transparent 27px,
          transparent 41px,
          rgba(255, 255, 255, 0.2) 42px,
          transparent 44px,
          transparent 58px,
          rgba(245, 200, 92, 0.22) 59px,
          rgba(245, 200, 92, 0.22) 61px,
          transparent 62px,
          transparent 76px
        );
      -webkit-mask-image: repeating-linear-gradient(
        180deg,
        transparent 0px,
        transparent 18px,
        rgba(0, 0, 0, 0.95) 55px,
        rgba(0, 0, 0, 0.95) 125px,
        transparent 165px,
        transparent 180px
      );
      mask-image: repeating-linear-gradient(
        180deg,
        transparent 0px,
        transparent 18px,
        rgba(0, 0, 0, 0.95) 55px,
        rgba(0, 0, 0, 0.95) 125px,
        transparent 165px,
        transparent 180px
      );
      filter: blur(0.9px);
      animation: speedStreaksFast 0.13s linear infinite;
    }
    .speed-fx::after {
      background-image:
        repeating-linear-gradient(
          90deg,
          transparent 0px,
          transparent 15px,
          rgba(255, 255, 255, 0.2) 16px,
          rgba(255, 255, 255, 0.2) 20px,
          transparent 21px,
          transparent 46px,
          rgba(255, 213, 79, 0.2) 47px,
          rgba(255, 213, 79, 0.2) 50px,
          transparent 51px,
          transparent 84px
        );
      -webkit-mask-image: repeating-linear-gradient(
        180deg,
        transparent 0px,
        rgba(0, 0, 0, 0.85) 35px,
        rgba(0, 0, 0, 0.85) 105px,
        transparent 150px,
        transparent 180px
      );
      mask-image: repeating-linear-gradient(
        180deg,
        transparent 0px,
        rgba(0, 0, 0, 0.85) 35px,
        rgba(0, 0, 0, 0.85) 105px,
        transparent 150px,
        transparent 180px
      );
      filter: blur(1.8px);
      animation: speedStreaksFast 0.095s linear infinite;
    }
    @keyframes speedStreaksFast {
      from { transform: translate3d(0, 0, 0); }
      to { transform: translate3d(0, 180px, 0); }
    }
    .casino-stage.landed .sheen {
      animation: sheenSweep 0.65s ease-out forwards;
    }
    @keyframes sheenSweep {
      0% { transform: translateX(-140%); }
      100% { transform: translateX(140%); }
    }

    .sparkles {
      position: absolute;
      inset: -16px;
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
      box-shadow: 0 0 10px var(--spark-color, #ffd54f);
      opacity: 0;
      animation: sparkBurst 0.7s cubic-bezier(0.16, 1, 0.3, 1) forwards;
    }
    @keyframes sparkBurst {
      0% { opacity: 1; transform: translate(-50%, -50%) scale(0.4); }
      70% { opacity: 1; }
      100% { opacity: 0; transform: translate(calc(-50% + var(--dx)), calc(-50% + var(--dy))) scale(1.15); }
    }

    .result-title-area {
      position: relative;
      margin-top: 14px;
      text-align: center;
      height: 98px;
      padding-bottom: 20px;
      box-sizing: border-box;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      width: 100%;
    }
    /* Vintage Cinema Ticket Stub */
    .jackpot-ribbon {
      position: relative;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      padding: 6px 22px;
      font-size: 0.68rem;
      font-weight: 800;
      letter-spacing: 1.5px;
      text-transform: uppercase;
      color: #f5d27a;
      margin-bottom: 10px;
      animation: revealUp 0.22s ease-out;
      filter: drop-shadow(0 2px 8px rgba(0, 0, 0, 0.45));
    }
    .jackpot-ribbon .ticket-bg {
      position: absolute;
      inset: 0;
      width: 100%;
      height: 100%;
      pointer-events: none;
      z-index: 0;
    }
    .jackpot-ribbon .ticket-label {
      position: relative;
      z-index: 1;
    }
    .movie-title {
      font-size: 1.15rem;
      font-weight: 700;
      color: #ffffff;
      margin: 0;
      line-height: 1.25;
      cursor: pointer;
      text-shadow: 0 2px 8px rgba(0, 0, 0, 0.65);
      animation: revealUp 0.25s ease-out;
    }
    .movie-subtitle {
      position: absolute;
      bottom: 2px;
      left: 0;
      right: 0;
      font-size: 0.76rem;
      color: rgba(255, 255, 255, 0.68);
      margin: 0;
    }
    .ready-text {
      display: inline-block;
      font-size: 1.15rem;
      font-weight: 800;
      line-height: 1.1;
      letter-spacing: 4px;
      text-transform: uppercase;
      color: #ffe8a3;
      text-shadow: 0 0 10px rgba(245, 200, 92, 0.45);
      cursor: pointer;
      user-select: none;
    }
    .spinning-text {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 4px;
      font-size: 1.15rem;
      font-weight: 800;
      line-height: 1.1;
      text-transform: uppercase;
      user-select: none;
    }
    .spin-char {
      display: inline-block;
      color: rgba(245, 200, 92, 0.52);
      text-shadow: 0 0 4px rgba(245, 200, 92, 0.2);
      animation: neonChase 2.2s ease-in-out infinite;
    }
    @keyframes neonChase {
      0%, 100% {
        color: rgba(245, 200, 92, 0.52);
        text-shadow: 0 0 4px rgba(245, 200, 92, 0.2);
      }
      40% {
        color: #ffe8a3;
        text-shadow: 0 0 10px rgba(245, 200, 92, 0.55);
      }
    }
    @keyframes revealUp {
      from { opacity: 0; transform: translateY(6px); }
      to { opacity: 1; transform: translateY(0); }
    }

    .empty {
      margin: auto 0;
      text-align: center;
      padding: 40px 12px;
      color: var(--secondary-text-color, #aaa);
      font-size: 0.9rem;
    }

    /* Exact More Information Card Button Styles */
    .actions {
      display: flex;
      gap: 10px;
    }
    .spin-btn {
      flex: 1;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      padding: 11px 16px;
      box-sizing: border-box;
      background: rgba(255, 255, 255, 0.08);
      color: #ffffff;
      border: 1px solid rgba(255, 255, 255, 0.18);
      border-radius: 24px;
      font-size: 0.92rem;
      font-weight: 600;
      cursor: pointer;
      box-shadow: 0 4px 14px rgba(0, 0, 0, 0.25);
      backdrop-filter: blur(8px);
      -webkit-backdrop-filter: blur(8px);
      transition: all 0.2s ease;
    }
    .spin-btn ha-icon {
      --mdc-icon-size: 20px;
      color: #f5c85c;
    }
    .spin-btn:hover:not(:disabled) {
      background: rgba(245, 200, 92, 0.18);
      border-color: rgba(245, 200, 92, 0.5);
      transform: translateY(-1px);
    }
    .spin-btn:active:not(:disabled) {
      transform: scale(0.98);
    }

    .primary-play-btn {
      flex: 1;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      padding: 11px 16px;
      box-sizing: border-box;
      background: rgba(3, 169, 244, 0.15);
      color: #ffffff;
      border: 1px solid rgba(3, 169, 244, 0.35);
      border-radius: 24px;
      font-size: 0.92rem;
      font-weight: 600;
      cursor: pointer;
      box-shadow: 0 4px 14px rgba(0, 0, 0, 0.25);
      backdrop-filter: blur(8px);
      -webkit-backdrop-filter: blur(8px);
      transition: all 0.2s ease;
    }
    .primary-play-btn ha-icon {
      --mdc-icon-size: 20px;
      color: #03a9f4;
      transition: color 0.2s ease;
    }
    .primary-play-btn:hover:not(:disabled) {
      background: rgba(3, 169, 244, 0.28);
      color: #ffffff;
      border-color: rgba(3, 169, 244, 0.6);
      box-shadow: 0 6px 20px rgba(0, 0, 0, 0.35), 0 0 16px rgba(3, 169, 244, 0.3);
      transform: translateY(-1px);
    }
    .primary-play-btn:hover:not(:disabled) ha-icon {
      color: #ffffff;
    }
    .primary-play-btn:active:not(:disabled) {
      transform: scale(0.98);
    }
    .spin-btn:disabled,
    .primary-play-btn:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }
  `;

  public open(
    items: MediaItem[],
    _playTargets: PlayTarget[] = [],
    callbacks?: { onDetails?: (item: MediaItem) => void; onPlay?: (item: MediaItem) => void }
  ): void {
    this._spinSeq++;
    this._activeAnimSeq++;
    this._stopAnim();
    this._allItems = items.filter((i) => i.type === 'Movie');
    this._onDetails = callbacks?.onDetails || callbacks?.onPlay;
    this._seenIds.clear();
    this._revealedItem = null;
    this._hasSpun = false;
    this._spinCount = 0;
    this._haloColor = '';
    this._spinning = false;
    this._justLanded = false;
    this._suspended = false;
    this._reelSlots = [{ kind: 'mystery' }];
    this._currentOffset = 0;
    this._poolSize = filterRouletteItems(this._allItems, this._filters).length;
    this._open = true;
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', this._handleKeyDown);
    void this.updateComplete.then(() => this._applyStripTransform(0));
  }

  /** Restore the Roulette modal when returning from the More Information modal. */
  public resume(): void {
    if (!this._open) return;
    this._suspended = false;
    document.body.style.overflow = 'hidden';
  }

  public close(): void {
    this._spinSeq++;
    this._activeAnimSeq++;
    this._stopAnim();
    this._open = false;
    this._suspended = false;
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

  /** Update filters WITHOUT auto-spinning; only updates match count & resets seen pool. */
  private _updateFilters(patch: Partial<RouletteFilters>): void {
    if (this._spinning) return;
    fireHaptic('selection', 8);
    const next = { ...this._filters, ...patch };
    if (patch.favoritesOnly === true && next.unwatchedOnly) {
      if (filterRouletteItems(this._allItems, next).length === 0) {
        next.unwatchedOnly = false;
      }
    }
    this._filters = next;
    this._seenIds.clear();
    this._poolSize = filterRouletteItems(this._allItems, next).length;
  }

  private _buildDecoys(pool: MediaItem[], winner: MediaItem, startItemId: string | null, count: number): MediaItem[] {
    // When pool has 2–3 movies, include winner in decoy pool so the reel alternates visually
    // instead of repeating a single non-winner poster for the entire spin.
    const others = pool.filter((i) => i.id !== winner.id);
    const source = pool.length <= 3 ? pool : (others.length > 0 ? others : pool);
    const decoys: MediaItem[] = [];
    for (let i = 0; i < count; i++) {
      const prevId = decoys.length > 0 ? decoys[decoys.length - 1].id : startItemId;
      const isLastDecoy = i === count - 1;
      const candidates = source.filter((item) => {
        if (source.length > 1 && prevId && item.id === prevId) return false;
        if (isLastDecoy && others.length > 0 && item.id === winner.id) return false;
        return true;
      });
      const pickPool = candidates.length > 0 ? candidates : (others.length > 0 ? others : source);
      decoys.push(pickPool[Math.floor(Math.random() * pickPool.length)]);
    }
    return decoys;
  }

  private async _spin(): Promise<void> {
    // Unlock mobile Web Audio synchronously inside the user tap gesture before any await!
    this._unlockAudio();

    const seq = ++this._spinSeq;
    const wasSpinning = this._spinning && this._rafId !== null;
    // IMPORTANT: When tapped mid-spin, do NOT stop the active animation while preloading —
    // keep the wheel moving smoothly and only swap seamlessly once the new deck is ready!
    if (!wasSpinning) {
      this._stopAnim();
    }

    const pool = filterRouletteItems(this._allItems, this._filters);
    this._poolSize = pool.length;

    if (pool.length === 0) {
      this._stopAnim();
      this._spinning = false;
      this._justLanded = false;
      this._revealedItem = null;
      return;
    }

    const { item: winner, seenIds } = pickNextRouletteItem(pool, this._seenIds);
    this._seenIds = seenIds;
    if (!winner) return;

    // Casino anticipation spin: 4.5s to 6.5s with 24–36 slots drawn from a shuffled 10-movie deck
    const durationMs = 4500 + Math.random() * 2000;
    const decoyCount = Math.round(24 + ((durationMs - 4500) / 2000) * 12);

    // When tapped mid-spin, reuse the ALREADY-decoded posters from the active reel as the decoy deck
    // so the wheel accelerates IMMEDIATELY (0ms network wait!), while preloading the new winner
    // and backdrop in the background (they have 4.5–6.5s to finish before the reel reaches them).
    const existingMovies = wasSpinning
      ? Array.from(
          new Map(
            this._reelSlots
              .filter((s): s is { kind: 'movie'; item: MediaItem } => s.kind === 'movie')
              .map((s) => [s.item.id, s.item])
          ).values()
        )
      : [];
    const instantMidSpin = wasSpinning && existingMovies.length >= 2;

    const nonWinners = pool.filter((i) => i.id !== winner.id);
    const shuffledNonWinners = [...nonWinners].sort(() => Math.random() - 0.5);
    const deck = instantMidSpin
      ? existingMovies
      : (pool.length <= 3 ? pool : shuffledNonWinners.slice(0, Math.min(10, shuffledNonWinners.length)));

    const trailerCandidates = deck.filter((i) => i.id !== winner.id);
    const trailerPick =
      trailerCandidates.length > 0
        ? trailerCandidates[Math.floor(Math.random() * trailerCandidates.length)]
        : winner;

    fireHaptic('medium', 16);
    if (!wasSpinning) {
      this._spinning = true;
      this._justLanded = false;
      this._haloColor = '';
    }

    if (instantMidSpin) {
      // Fire-and-forget preload for the new winner & backdrop — zero wait before spinning!
      void preloadImage(safeMediaUrl(winner.poster_url), 2500);
      void preloadImage(safeMediaUrl(winner.backdrop_url), 2500);
    } else {
      const allReelUrls = Array.from(
        new Set(
          [
            ...(this._revealedItem ? [this._revealedItem] : []),
            winner,
            trailerPick,
            ...deck,
          ]
            .map((d) => safeMediaUrl(d.poster_url))
            .filter(Boolean)
        )
      );

      await Promise.all([
        preloadImage(safeMediaUrl(winner.backdrop_url), 900),
        ...allReelUrls.map((u) => preloadImage(u, 1200)),
      ]);

      if (seq !== this._spinSeq || !this._open) return;
    }

    // Capture the exact currently visible poster RIGHT NOW (after preload, zero freeze!)
    let startSlot: ReelSlot = { kind: 'mystery' };
    let startItemId: string | null = null;
    if (wasSpinning && this._reelSlots.length > 0) {
      const visibleIdx = Math.max(
        0,
        Math.min(this._reelSlots.length - 1, Math.round(this._currentOffset / REEL_ITEM_HEIGHT))
      );
      startSlot = this._reelSlots[visibleIdx];
      startItemId = startSlot.kind === 'movie' ? startSlot.item.id : null;
    } else if (this._revealedItem) {
      startSlot = { kind: 'movie', item: this._revealedItem };
      startItemId = this._revealedItem.id;
    }

    // Now stop the old RAF loop and seamlessly launch the new strip from startSlot!
    const animSeq = ++this._activeAnimSeq;
    this._stopAnim();
    const decoys = this._buildDecoys(deck, winner, startItemId, decoyCount);
    const slots: ReelSlot[] = [
      startSlot,
      ...decoys.map((item): ReelSlot => ({ kind: 'movie', item })),
      { kind: 'movie', item: winner },
      { kind: 'movie', item: trailerPick },
    ];
    const winnerIndex = slots.length - 2;
    const endOffset = winnerIndex * REEL_ITEM_HEIGHT;

    this._revealedItem = null;
    this._justLanded = false;
    this._haloColor = '';
    this._spinning = true;
    this._reelSlots = slots;
    this._currentOffset = 0;
    await this.updateComplete;
    if (animSeq !== this._activeAnimSeq || !this._open) return;
    this._applyStripTransform(0);

    const stripEl = this.renderRoot?.querySelector('.reel-strip') as HTMLElement | null;
    const speedFxEl = this.renderRoot?.querySelector('.speed-fx') as HTMLElement | null;
    const overshootPx = 10;
    const mainPhaseRatio = 0.955;
    const penultimateHalfwayOffset = (winnerIndex - 0.5) * REEL_ITEM_HEIGHT;
    const startTime = performance.now();
    let lastSlotIndex = 0;
    let firedFinalHalfTick = false;

    const tickFrame = (now: number) => {
      if (animSeq !== this._activeAnimSeq || !this._open) return;

      const elapsed = now - startTime;
      const t = Math.min(1, elapsed / durationMs);
      let offset: number;
      let speedFxOpacity = 0;

      if (t <= mainPhaseRatio) {
        const u = t / mainPhaseRatio;
        const baseEase = 1 - Math.pow(1 - u, 2.7);
        const ramp = u < 0.1 ? (u / 0.1) * (u / 0.1) * (3 - 2 * (u / 0.1)) : 1;
        const eased = baseEase * (0.35 + 0.65 * ramp);
        offset = eased * (endOffset + overshootPx);

        const velocityNorm = Math.sin(Math.min(1, u / 0.12) * Math.PI * 0.5) * Math.pow(1 - u, 1.5);
        speedFxOpacity = Math.max(0, Math.min(1, velocityNorm * 1.45));
      } else {
        const s = (t - mainPhaseRatio) / (1 - mainPhaseRatio);
        const settle = 0.5 - 0.5 * Math.cos(Math.PI * s);
        offset = endOffset + overshootPx * (1 - settle);
        speedFxOpacity = 0;
      }

      this._currentOffset = offset;
      if (stripEl) {
        stripEl.style.transform = `translate3d(0, -${offset.toFixed(2)}px, 0)`;
      }
      if (speedFxEl) {
        speedFxEl.style.opacity = speedFxOpacity.toFixed(2);
      }

      // Fire a tick at each poster boundary crossing
      const currentSlot = Math.min(winnerIndex - 1, Math.floor(offset / REEL_ITEM_HEIGHT));
      if (currentSlot > lastSlotIndex) {
        lastSlotIndex = currentSlot;
        this._playTickSound(t);
        fireHaptic('selection', 10);
      }

      // Extra suspense tick halfway through the final poster before overshoot & lock-in clunk
      if (!firedFinalHalfTick && offset >= penultimateHalfwayOffset && t < mainPhaseRatio) {
        firedFinalHalfTick = true;
        this._playTickSound(0.92);
        fireHaptic('selection', 12);
      }

      if (t < 1) {
        this._rafId = window.requestAnimationFrame(tickFrame);
      } else {
        this._rafId = null;
        // If a newer mid-spin tap is already preloading, don't prematurely finalize/chime
        if (seq !== this._spinSeq) return;
        this._currentOffset = endOffset;
        if (stripEl) {
          stripEl.style.transform = `translate3d(0, -${endOffset}px, 0)`;
        }
        if (speedFxEl) {
          speedFxEl.style.opacity = '0';
        }
        // Extract subtle poster-matched cinema halo from the rendered winning poster element
        try {
          const slotImgs = this.renderRoot?.querySelectorAll('.reel-slot img');
          const winnerImg = slotImgs?.[winnerIndex - 1] as HTMLImageElement | undefined;
          const exactWinnerImg = this.renderRoot?.querySelector(
            `.reel-slot[data-idx="${winnerIndex}"] img`
          ) as HTMLImageElement | null;
          const color = extractDominantColorFromElement(exactWinnerImg || winnerImg || null);
          if (color) {
            this._haloColor = color;
          }
        } catch {
          // ignore CORS/canvas errors
        }

        this._spinning = false;
        this._hasSpun = true;
        this._spinCount += 1;
        this._revealedItem = winner;
        this._justLanded = true;

        this._playLockSound();
        fireHaptic('medium', 20);
        this._chimeTimer = window.setTimeout(() => {
          this._chimeTimer = null;
          if (animSeq !== this._activeAnimSeq || seq !== this._spinSeq || !this._open) return;
          this._playJackpotSound();
          fireHaptic('success', [25, 35, 55]);
        }, 150);
      }
    };

    this._rafId = window.requestAnimationFrame(tickFrame);
  }

  private _handleReelClick(): void {
    if (this._poolSize === 0) return;
    // Tapping the poster always spins (or re-spins from the currently visible poster if mid-spin!)
    void this._spin();
  }

  private _handleOpenDetails(): void {
    if (!this._revealedItem || this._spinning) return;
    fireHaptic('light', 12);
    const picked = this._revealedItem;
    this._suspended = true;
    if (this._onDetails) {
      this._onDetails(picked);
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
    if (!this._open || this._suspended) return nothing;

    const genres = this._getAvailableGenres();
    const item = this._revealedItem;
    const backdropUrl = item ? safeMediaUrl(item.backdrop_url || item.poster_url) : '';
    const spinButtonLabel = this._hasSpun
      ? (localize(this.lang, 'roulette.reroll') || 'Spin Again')
      : (localize(this.lang, 'roulette.spin') || 'Spin');

    const sparkCoords = [
      { dx: '-95px', dy: '-115px', c: '#ffd54f' },
      { dx: '98px', dy: '-105px', c: '#fff176' },
      { dx: '-108px', dy: '14px', c: '#ffd54f' },
      { dx: '112px', dy: '20px', c: '#ffffff' },
      { dx: '-80px', dy: '125px', c: '#ffd54f' },
      { dx: '86px', dy: '118px', c: '#fff176' },
      { dx: '0px', dy: '-145px', c: '#ffffff' },
      { dx: '0px', dy: '148px', c: '#ffd54f' },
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
          role="dialog"
          aria-modal="true"
          aria-label="${localize(this.lang, 'roulette.title') || 'Movie Roulette'}"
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
                <span>${localize(this.lang, 'roulette.title') || 'Movie Roulette'}</span>
              </h3>
              <div class="header-actions">
                <button
                  class="action-btn"
                  @click=${this._toggleMute}
                  title=${this._muted ? 'Unmute reel sounds' : 'Mute reel sounds'}
                  aria-label=${this._muted ? 'Unmute' : 'Mute'}
                >
                  <ha-icon icon=${this._muted ? 'mdi:volume-off' : 'mdi:volume-high'}></ha-icon>
                </button>
                <button class="action-btn" @click=${this.close} aria-label="Close">
                  <ha-icon icon="mdi:close"></ha-icon>
                </button>
              </div>
            </div>

            <div class="filters">
              <button
                class="chip unwatched-chip ${this._filters.unwatchedOnly ? 'active' : ''}"
                @click=${() => this._updateFilters({ unwatchedOnly: !this._filters.unwatchedOnly })}
                title="${localize(this.lang, 'roulette.unwatched') || 'Unwatched'}"
              >
                ${localize(this.lang, 'roulette.unwatched') || 'Unwatched'}
              </button>
              <button
                class="action-btn favorite-btn ${this._filters.favoritesOnly ? 'active' : ''}"
                @click=${() => this._updateFilters({ favoritesOnly: !this._filters.favoritesOnly })}
                title="${localize(this.lang, 'roulette.favorites') || 'Favorites'}"
                aria-label="${localize(this.lang, 'roulette.favorites') || 'Favorites'}"
              >
                <ha-icon icon=${this._filters.favoritesOnly ? 'mdi:heart' : 'mdi:heart-outline'}></ha-icon>
              </button>
              <button
                class="chip ${this._filters.newlyAddedOnly ? 'active' : ''}"
                @click=${() => this._updateFilters({ newlyAddedOnly: !this._filters.newlyAddedOnly })}
              >
                ${localize(this.lang, 'roulette.new') || 'New'}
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
                      <option value="" ?selected=${this._filters.genre === ''}>
                        ${localize(this.lang, 'roulette.all_genres') || 'All Genres'}
                      </option>
                      ${genres.map(
                        (g) => html`<option value=${g} ?selected=${this._filters.genre === g}>${g}</option>`
                      )}
                    </select>
                  `
                : nothing}
              <select
                class="filter-select"
                .value=${this._filters.decade}
                @change=${(e: Event) =>
                  this._updateFilters({ decade: (e.target as HTMLSelectElement).value as RouletteDecade })}
              >
                <option value="" ?selected=${this._filters.decade === ''}>
                  ${localize(this.lang, 'roulette.all_decades') || 'All Decades'}
                </option>
                <option value="2020s" ?selected=${this._filters.decade === '2020s'}>2020s</option>
                <option value="2010s" ?selected=${this._filters.decade === '2010s'}>2010s</option>
                <option value="2000s" ?selected=${this._filters.decade === '2000s'}>2000s</option>
                <option value="1990s_older" ?selected=${this._filters.decade === '1990s_older'}>90s &amp; Older</option>
              </select>
            </div>

            <div
              class="casino-stage ${this._spinning ? 'spinning' : ''} ${this._justLanded && !this._spinning ? 'landed' : ''}"
              style=${this._haloColor ? `--cinema-halo: ${this._haloColor};` : ''}
            >
              <div class="marquee-lights">
                ${[0, 1, 2, 3, 4, 5, 6, 7, 8].map(() => html`<span class="bulb"></span>`)}
              </div>

              ${this._poolSize === 0
                ? html`
                    <div class="empty">
                      ${localize(this.lang, 'roulette.empty_hint') || 'No movies match these filters.'}
                    </div>
                  `
                : html`
                    <div class="reel-housing">
                      <span class="pointer">▸</span>
                      <div class="reel-wrapper" @click=${this._handleReelClick}>
                        <div class="reel-viewport">
                          <div
                            class="reel-strip"
                            style="transform: translate3d(0, -${this._currentOffset}px, 0);"
                          >
                            ${this._reelSlots.map((slot, idx) => {
                              if (slot.kind === 'mystery') {
                                return html`
                                  <div class="reel-slot" data-idx=${idx}>
                                    <div class="mystery-card">
                                      <span class="mystery-mark">?</span>
                                    </div>
                                  </div>
                                `;
                              }
                              const src = safeMediaUrl(slot.item.poster_url);
                              return html`
                                <div class="reel-slot" data-idx=${idx}>
                                  ${src
                                    ? html`<img src=${src} alt=${slot.item.name} decoding="sync" />`
                                    : nothing}
                                </div>
                              `;
                            })}
                          </div>
                          <div class="speed-fx"></div>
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
                      <span class="pointer">◂</span>
                    </div>

                    <div class="result-title-area">
                      ${this._spinning
                        ? html`
                            <div class="spinning-text">
                              ${Array.from(
                                (localize(this.lang, 'roulette.spinning') || 'Spinning').replace(/[.…]+$/, '')
                              ).map(
                                (ch, i) => html`
                                  <span
                                    class="spin-char"
                                    style="animation-delay: ${(i * 0.16).toFixed(2)}s"
                                    >${ch === ' ' ? '\u00A0' : ch}</span
                                  >
                                `
                              )}
                            </div>
                          `
                        : item
                          ? html`
                              <div class="jackpot-ribbon">
                                <svg
                                  class="ticket-bg"
                                  viewBox="0 0 200 30"
                                  preserveAspectRatio="none"
                                  aria-hidden="true"
                                >
                                  <defs>
                                    <linearGradient id="ticketFill" x1="0" y1="0" x2="0" y2="1">
                                      <stop offset="0%" stop-color="rgba(46, 36, 18, 0.92)" />
                                      <stop offset="100%" stop-color="rgba(26, 20, 11, 0.94)" />
                                    </linearGradient>
                                  </defs>
                                  <path
                                    d="M 4,1 H 196 A 3,3 0 0 1 199,4 V 9.5 A 5.5,5.5 0 0 0 199,20.5 V 26 A 3,3 0 0 1 196,29 H 4 A 3,3 0 0 1 1,26 V 20.5 A 5.5,5.5 0 0 0 1,9.5 V 4 A 3,3 0 0 1 4,1 Z"
                                    fill="url(#ticketFill)"
                                    stroke="rgba(245, 200, 92, 0.78)"
                                    stroke-width="1.2"
                                    vector-effect="non-scaling-stroke"
                                  />
                                  <rect
                                    x="9"
                                    y="4"
                                    width="182"
                                    height="22"
                                    rx="2"
                                    fill="none"
                                    stroke="rgba(245, 200, 92, 0.36)"
                                    stroke-width="1"
                                    stroke-dasharray="3.5 3"
                                    vector-effect="non-scaling-stroke"
                                  />
                                </svg>
                                <span class="ticket-label">
                                  ${localize(this.lang, 'roulette.pick_badge') || "Tonight's Pick"} · #${this._spinCount}
                                </span>
                              </div>
                              <div class="movie-title" @click=${this._handleOpenDetails}>
                                ${item.name}
                              </div>
                              <div class="movie-subtitle">
                                ${this._poolSize} ${localize(this.lang, 'roulette.matching_movies') || 'matching movies'}
                              </div>
                            `
                          : html`
                              <div class="ready-text" @click=${() => void this._spin()}>
                                ${localize(this.lang, 'roulette.ready_title') || 'Ready to Roll?'}
                              </div>
                              <div class="movie-subtitle">
                                ${this._poolSize} ${localize(this.lang, 'roulette.matching_movies') || 'matching movies'}
                              </div>
                            `}
                    </div>
                  `}
            </div>

            <div class="actions">
              <button
                class="spin-btn"
                ?disabled=${this._poolSize === 0 || this._spinning}
                @click=${() => void this._spin()}
              >
                <ha-icon icon="mdi:dice-multiple"></ha-icon>
                <span>${spinButtonLabel}</span>
              </button>
              <button
                class="primary-play-btn"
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

/** Resume the Roulette modal after closing the More Information dialog. */
export function resumeJellyHARouletteModal(): void {
  _globalRouletteModal?.resume();
}
