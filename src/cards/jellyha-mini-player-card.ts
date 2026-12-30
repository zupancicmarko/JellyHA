/**
 * JellyHA Floating Mini-Player Bar Card
 *
 * Ultra-compact 1-row sticky bar for mobile and desktop dashboards.
 * Appears only while playing/paused (zero footprint when idle), floats via a
 * body portal so HA section/card overflow never clips it, and expands on tap
 * into a full Now Playing pop-up sheet.
 */

import { LitElement, html, css, render, TemplateResult, nothing } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import {
    HassEntity,
    HomeAssistant,
    JellyHAMiniPlayerCardConfig,
    MiniPlayerSubtitleField,
} from '../shared/types';
import { isSafeExternalUrl } from '../shared/safe-url';
import { addImageParams, formatRuntime } from '../shared/utils';
import { extractDominantColor } from '../shared/color-utils';
import {
    MODAL_SCRIM_BACKGROUND,
    MODAL_SCRIM_BLUR,
    MODAL_SURFACE_BORDER,
    MODAL_SURFACE_SHADOW,
} from '../styles/modal-tokens';
import '../editors/jellyha-mini-player-editor';

export function resolveActiveMiniPlayer(
    hass: HomeAssistant | undefined,
    config: JellyHAMiniPlayerCardConfig | undefined
): HassEntity | null {
    if (!hass?.states || !config) return null;

    let candidates: string[] = [];
    if (Array.isArray(config.entities) && config.entities.length > 0) {
        candidates = config.entities.filter(Boolean);
    } else if (config.entity) {
        candidates = [config.entity];
    } else {
        candidates = Object.keys(hass.states)
            .filter(
                (id) =>
                    id.startsWith('media_player.jellyha_') &&
                    !id.includes('_library_browser') &&
                    !id.endsWith('_browser')
            )
            .sort();
    }

    let pausedFallback: HassEntity | null = null;
    for (const id of candidates) {
        const st = hass.states[id];
        if (!st) continue;
        if (st.state === 'playing') return st;
        if (st.state === 'paused' && !pausedFallback) {
            pausedFallback = st;
        }
    }
    return pausedFallback;
}

export function computeMiniPlayerProgress(stateObj: HassEntity | null): number {
    if (!stateObj?.attributes) return 0;
    const attrs = stateObj.attributes as Record<string, any>;
    if (typeof attrs.progress_percent === 'number' && Number.isFinite(attrs.progress_percent)) {
        return Math.max(0, Math.min(100, Math.round(attrs.progress_percent)));
    }
    const pos = Number(attrs.media_position);
    const dur = Number(attrs.media_duration);
    if (Number.isFinite(pos) && Number.isFinite(dur) && dur > 0) {
        return Math.max(0, Math.min(100, Math.round((pos / dur) * 100)));
    }
    return 0;
}

@customElement('jellyha-mini-player-card')
export class JellyHAMiniPlayerCard extends LitElement {
    @property({ attribute: false }) public hass!: HomeAssistant;
    @property({ type: Boolean }) public preview: boolean = false;
    @state() private _config!: JellyHAMiniPlayerCardConfig;
    @state() private _expanded: boolean = false;
    @state() private _expandedEntityId: string | null = null;
    @state() private _dominantColor: string | null = null;
    @state() private _longPressProgress: number = 0;

    private _portalContainer: HTMLElement | null = null;
    private _expandedCardEl: any = null;
    private _cachedColorArtwork: string | null = null;
    private _longPressRaf: number | null = null;
    private _longPressStartMs: number = 0;
    private _longPressConsumed: boolean = false;
    private _longPressEntity: HassEntity | null = null;

    public setConfig(config: JellyHAMiniPlayerCardConfig): void {
        if (!config) {
            throw new Error('Invalid configuration');
        }
        this._config = {
            floating: true,
            position: 'bottom',
            bottom_offset: 16,
            hide_when_idle: true,
            show_progress: true,
            show_stop_button: true,
            show_skip_segment: true,
            show_device_name: true,
            subtitle_items: ['series_episode', 'year', 'device'],
            tap_to_expand: true,
            expanded_display_mode: 'card',
            poster_accent_glow: true,
            background_opacity: 68,
            backdrop_blur: 22,
            ...config,
        };
    }

    public static getConfigElement(): HTMLElement {
        return document.createElement('jellyha-mini-player-editor');
    }

    public static getStubConfig(hass: HomeAssistant): Partial<JellyHAMiniPlayerCardConfig> {
        const states = hass?.states || {};
        const entity =
            Object.keys(states).find(
                (e) =>
                    e.startsWith('media_player.jellyha_') &&
                    !e.includes('_library_browser') &&
                    !e.endsWith('_browser')
            ) || '';
        return {
            entity,
            floating: true,
            position: 'bottom',
            bottom_offset: 16,
            hide_when_idle: true,
            show_progress: true,
            show_stop_button: true,
            show_skip_segment: true,
            tap_to_expand: true,
        };
    }

    public getCardSize(): number {
        return this._config?.floating !== false ? 0 : 1;
    }

    public connectedCallback(): void {
        super.connectedCallback();
        if (typeof globalThis.addEventListener === 'function') {
            globalThis.addEventListener('keydown', this._handleKeyDown);
        }
        this._syncPortal();
    }

    public disconnectedCallback(): void {
        super.disconnectedCallback();
        if (typeof globalThis.removeEventListener === 'function') {
            globalThis.removeEventListener('keydown', this._handleKeyDown);
        }
        this._cancelLongPress();
        this._expanded = false;
        this._destroyPortal();
    }

    protected updated(): void {
        const active = this._getActivePlayer();
        const artwork = active ? this._getMediaArtwork(active) : '';
        if (artwork && artwork !== this._cachedColorArtwork) {
            this._cachedColorArtwork = artwork;
            const thumbUrl = addImageParams(artwork, 80);
            const cached = extractDominantColor(thumbUrl, (color) => {
                if (this._cachedColorArtwork === artwork && color && color !== this._dominantColor) {
                    this._dominantColor = color;
                    this._syncPortal();
                }
            });
            if (cached && cached !== this._dominantColor) {
                this._dominantColor = cached;
            }
        } else if (!artwork && this._cachedColorArtwork) {
            this._cachedColorArtwork = null;
            this._dominantColor = null;
        }
        this._syncPortal();
    }

    private _handleKeyDown = (e: KeyboardEvent): void => {
        if (e.key === 'Escape' && this._expanded) {
            this._closeExpanded();
            e.stopPropagation();
        }
    };

    private _isEditMode(): boolean {
        if (this.preview) return true;
        if (typeof window !== 'undefined' && window.location?.search?.includes('edit=1')) {
            return true;
        }
        return false;
    }

    private _ensurePortal(): void {
        if (typeof document === 'undefined') return;
        if (!this._portalContainer) {
            this._portalContainer = document.createElement('div');
            this._portalContainer.className = 'jellyha-mini-player-portal';
            document.body.appendChild(this._portalContainer);
        }
    }

    private _destroyPortal(): void {
        this._expandedCardEl = null;
        if (this._portalContainer) {
            render(html``, this._portalContainer);
            this._portalContainer.remove();
            this._portalContainer = null;
        }
    }

    private _getActivePlayer(): HassEntity | null {
        return resolveActiveMiniPlayer(this.hass, this._config);
    }

    private _getMediaArtwork(stateObj: HassEntity): string {
        const attrs = stateObj.attributes as Record<string, any>;
        const raw = String(attrs.image_url || attrs.entity_picture || attrs.backdrop_url || '').trim();
        if (!raw) return '';
        return raw.startsWith('/') || isSafeExternalUrl(raw) ? raw : '';
    }

    private _getAccentRgb(stateObj: HassEntity): string | null {
        const rgb = (stateObj.attributes as Record<string, any>)?.poster_dominant_rgb;
        if (Array.isArray(rgb) && rgb.length === 3) {
            const [r, g, b] = rgb.map((n) => Math.max(0, Math.min(255, Number(n) || 0)));
            return `${r}, ${g}, ${b}`;
        }
        return null;
    }

    private _getSubtitle(stateObj: HassEntity): string {
        const attrs = stateObj.attributes as Record<string, any>;
        const fields: MiniPlayerSubtitleField[] = Array.isArray(this._config?.subtitle_items)
            ? this._config.subtitle_items
            : ['series_episode', 'year', 'device'];

        const parts: string[] = [];
        for (const field of fields) {
            switch (field) {
                case 'series_episode': {
                    const series = attrs.series_title || attrs.media_series_title;
                    const s = attrs.season ?? attrs.media_season;
                    const e = attrs.episode ?? attrs.media_episode;
                    if (series && s != null && e != null) {
                        parts.push(`${series} · S${String(s).padStart(2, '0')}E${String(e).padStart(2, '0')}`);
                    } else if (s != null && e != null) {
                        parts.push(`S${String(s).padStart(2, '0')}E${String(e).padStart(2, '0')}`);
                    } else if (series) {
                        parts.push(String(series));
                    } else if (attrs.artist_name || attrs.media_artist) {
                        parts.push(String(attrs.artist_name || attrs.media_artist));
                    }
                    break;
                }
                case 'episode_title': {
                    const epTitle = attrs.episode_title || (attrs.series_title ? attrs.title : null);
                    if (epTitle) parts.push(String(epTitle));
                    break;
                }
                case 'year': {
                    if (attrs.year) parts.push(String(attrs.year));
                    break;
                }
                case 'rating': {
                    const r = attrs.community_rating ?? attrs.rating;
                    if (r != null && Number.isFinite(Number(r)) && Number(r) > 0) {
                        parts.push(`★ ${Number(r).toFixed(1)}`);
                    }
                    break;
                }
                case 'genres': {
                    if (Array.isArray(attrs.genres) && attrs.genres.length > 0) {
                        parts.push(attrs.genres.slice(0, 2).join(', '));
                    }
                    break;
                }
                case 'runtime': {
                    const mins = Number(attrs.runtime_minutes)
                        || (Number(attrs.media_duration) > 0 ? Math.round(Number(attrs.media_duration) / 60) : 0);
                    if (mins > 0) {
                        parts.push(formatRuntime(mins));
                    }
                    break;
                }
                case 'user': {
                    if (attrs.user_name) parts.push(String(attrs.user_name));
                    break;
                }
                case 'device': {
                    if (this._config?.show_device_name !== false && attrs.device_name) {
                        parts.push(String(attrs.device_name));
                    }
                    break;
                }
                case 'client': {
                    if (attrs.client) parts.push(String(attrs.client));
                    break;
                }
                case 'media_type': {
                    if (attrs.media_type) parts.push(String(attrs.media_type));
                    break;
                }
            }
        }
        return parts.join(' · ') || (stateObj.state === 'paused' ? 'Paused' : 'Playing');
    }

    private async _togglePlayPause(e: Event, stateObj: HassEntity): Promise<void> {
        e.stopPropagation();
        if (this._longPressConsumed) {
            this._longPressConsumed = false;
            return;
        }
        if (!this.hass) return;
        const service = stateObj.state === 'paused' ? 'media_play' : 'media_pause';
        await this.hass.callService('media_player', service, {
            entity_id: stateObj.entity_id,
        });
    }

    private _startLongPress(e: PointerEvent, stateObj: HassEntity): void {
        e.stopPropagation();
        this._cancelLongPress();
        this._longPressConsumed = false;
        this._longPressEntity = stateObj;
        this._longPressStartMs = performance.now();
        const HOLD_DURATION_MS = 900;

        const tick = (now: number) => {
            const elapsed = now - this._longPressStartMs;
            const pct = Math.min(1, elapsed / HOLD_DURATION_MS);
            this._longPressProgress = pct;
            this._syncPortal();
            if (pct >= 1) {
                this._longPressConsumed = true;
                const target = this._longPressEntity;
                this._cancelLongPress();
                if (target) {
                    this._stopPlayback(e, target);
                }
                return;
            }
            this._longPressRaf = requestAnimationFrame(tick);
        };

        this._longPressRaf = requestAnimationFrame(tick);
    }

    private _cancelLongPress = (): void => {
        if (this._longPressRaf !== null) {
            cancelAnimationFrame(this._longPressRaf);
            this._longPressRaf = null;
        }
        this._longPressEntity = null;
        if (this._longPressProgress !== 0) {
            this._longPressProgress = 0;
            this._syncPortal();
        }
    };

    private async _stopPlayback(e: Event, stateObj: HassEntity): Promise<void> {
        e.stopPropagation();
        if (!this.hass) return;
        await this.hass.callService('media_player', 'media_stop', {
            entity_id: stateObj.entity_id,
        });
    }

    private async _skipSegment(e: Event, stateObj: HassEntity): Promise<void> {
        e.stopPropagation();
        if (!this.hass) return;
        await this.hass.callService('jellyha', 'skip_segment', {
            entity_id: stateObj.entity_id,
        });
    }

    private _openExpanded(stateObj: HassEntity): void {
        if (this._config?.tap_to_expand === false) return;
        this._expandedEntityId = stateObj.entity_id;
        this._expanded = true;
        this._syncPortal();
    }

    private _closeExpanded = (): void => {
        this._expanded = false;
        this._expandedCardEl = null;
        this._syncPortal();
    };

    private _renderBarMarkup(stateObj: HassEntity, isFloating: boolean): TemplateResult {
        const attrs = stateObj.attributes as Record<string, any>;
        const title = String(attrs.title || attrs.media_title || attrs.friendly_name || 'Playing');
        const subtitle = this._getSubtitle(stateObj);
        const artwork = this._getMediaArtwork(stateObj);
        const isPaused = stateObj.state === 'paused';
        const progress = this._config?.show_progress !== false ? computeMiniPlayerProgress(stateObj) : null;
        const segmentType = this._config?.show_skip_segment !== false ? attrs.media_segment_type : null;
        const accentRgb = this._getAccentRgb(stateObj);
        const progressColor = this._dominantColor
            || (accentRgb ? `rgb(${accentRgb})` : 'var(--primary-color, #03a9f4)');
        const glowStyle = accentRgb
            ? `--mini-accent: ${accentRgb}; --mini-progress-color: ${progressColor};`
            : `--mini-accent: 3, 169, 244; --mini-progress-color: ${progressColor};`;
        const pos = this._config?.position === 'top' ? 'top' : 'bottom';
        const offset = Math.max(0, Number(this._config?.bottom_offset ?? 16));
        const bgOpacity = Math.max(0, Math.min(100, Number(this._config?.background_opacity ?? 68))) / 100;
        const blurPx = Math.max(0, Math.min(36, Number(this._config?.backdrop_blur ?? 22)));

        return html`
            <div
                class="mini-bar ${isFloating ? `floating pos-${pos}` : 'inline'} ${isPaused ? 'is-paused' : 'is-playing'}"
                style="${glowStyle} --mini-bg-alpha: ${bgOpacity.toFixed(2)}; --mini-blur: ${blurPx}px; ${isFloating ? `--mini-offset: ${offset}px;` : ''}"
                role="button"
                tabindex="0"
                @click=${() => this._openExpanded(stateObj)}
                @keydown=${(e: KeyboardEvent) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        this._openExpanded(stateObj);
                    }
                }}
            >
                <div class="mini-thumb-wrap">
                    ${artwork
                        ? html`<img class="mini-thumb" src=${artwork} alt=${title} />`
                        : html`<ha-icon icon="mdi:movie-play-outline"></ha-icon>`}
                    ${!isPaused
                        ? html`
                            <span class="mini-eq" aria-hidden="true">
                                <i></i><i></i><i></i>
                            </span>
                        `
                        : nothing}
                </div>

                <div class="mini-meta">
                    <div class="mini-title">${title}</div>
                    <div class="mini-subtitle">${subtitle}</div>
                </div>

                <div class="mini-actions">
                    ${segmentType
                        ? html`
                            <button
                                type="button"
                                class="mini-skip-pill"
                                title="Skip ${segmentType}"
                                @click=${(e: Event) => this._skipSegment(e, stateObj)}
                            >
                                <ha-icon icon="mdi:skip-forward"></ha-icon>
                                <span>Skip ${segmentType}</span>
                            </button>
                        `
                        : nothing}

                    <div class="mini-play-wrap">
                        <button
                            type="button"
                            class="mini-btn"
                            aria-label=${isPaused ? 'Play (Hold to Stop)' : 'Pause (Hold to Stop)'}
                            title=${isPaused ? 'Play (Hold to Stop)' : 'Pause (Hold to Stop)'}
                            @pointerdown=${(e: PointerEvent) => this._startLongPress(e, stateObj)}
                            @pointerup=${this._cancelLongPress}
                            @pointerleave=${this._cancelLongPress}
                            @pointercancel=${this._cancelLongPress}
                            @contextmenu=${(e: Event) => e.preventDefault()}
                            @click=${(e: Event) => this._togglePlayPause(e, stateObj)}
                        >
                            <ha-icon icon=${isPaused ? 'mdi:play' : 'mdi:pause'}></ha-icon>
                        </button>
                        ${this._longPressProgress > 0
                            ? html`
                                <svg class="mini-stop-ring" viewBox="0 0 40 40" aria-hidden="true">
                                    <circle
                                        cx="20"
                                        cy="20"
                                        r="18"
                                        stroke="#ef4444"
                                        stroke-width="3"
                                        fill="none"
                                        stroke-dasharray="113.1"
                                        stroke-dashoffset=${(113.1 * (1 - this._longPressProgress)).toFixed(1)}
                                        stroke-linecap="round"
                                        transform="rotate(-90 20 20)"
                                    />
                                </svg>
                            `
                            : nothing}
                    </div>

                    ${this._config?.tap_to_expand !== false
                        ? html`
                            <span class="mini-expand-hint" aria-hidden="true">
                                <ha-icon icon="mdi:chevron-up"></ha-icon>
                            </span>
                        `
                        : nothing}
                </div>

                ${progress !== null
                    ? html`
                        <div class="mini-progress-track">
                            <div class="mini-progress-fill" style="width: ${progress}%"></div>
                        </div>
                    `
                    : nothing}
            </div>
        `;
    }

    private _getPortalStyles(): TemplateResult {
        return html`
            <style>
                .mini-bar.floating {
                    position: fixed;
                    left: 50%;
                    transform: translateX(-50%);
                    z-index: 998;
                    width: min(560px, calc(100vw - 24px));
                    display: flex;
                    align-items: center;
                    gap: 12px;
                    padding: 10px 14px 16px;
                    box-sizing: border-box;
                    border-radius: var(--ha-card-border-radius, 12px);
                    background:
                        radial-gradient(ellipse 65% 120% at 8% 50%, rgba(var(--mini-accent, 3, 169, 244), 0.28), transparent 65%),
                        linear-gradient(180deg, rgba(255, 255, 255, 0.08) 0%, rgba(255, 255, 255, 0) 48%),
                        rgba(16, 19, 28, var(--mini-bg-alpha, 0.68));
                    backdrop-filter: blur(var(--mini-blur, 22px)) saturate(180%);
                    -webkit-backdrop-filter: blur(var(--mini-blur, 22px)) saturate(180%);
                    border: 1px solid rgba(255, 255, 255, 0.16);
                    box-shadow:
                        inset 0 1px 0 rgba(255, 255, 255, 0.22),
                        0 16px 40px rgba(0, 0, 0, 0.45),
                        0 4px 16px rgba(var(--mini-accent, 3, 169, 244), 0.14);
                    color: #ffffff;
                    cursor: pointer;
                    overflow: hidden;
                    animation: jellyhaMiniSlideIn 0.28s cubic-bezier(0.16, 1, 0.3, 1);
                    transition: transform 0.18s ease, box-shadow 0.2s ease, border-color 0.2s ease;
                    font-family: var(--paper-font-body1_-_font-family, Roboto, sans-serif);
                }
                .mini-bar.floating:hover {
                    border-color: rgba(255, 255, 255, 0.26);
                    box-shadow:
                        inset 0 1px 0 rgba(255, 255, 255, 0.28),
                        0 20px 46px rgba(0, 0, 0, 0.52),
                        0 6px 22px rgba(var(--mini-accent, 3, 169, 244), 0.22);
                }
                .mini-bar.floating.pos-bottom {
                    bottom: calc(var(--mini-offset, 16px) + env(safe-area-inset-bottom, 0px));
                }
                .mini-bar.floating.pos-top {
                    top: calc(var(--header-height, 56px) + var(--mini-offset, 16px) + env(safe-area-inset-top, 0px));
                    animation-name: jellyhaMiniSlideInTop;
                }
                @keyframes jellyhaMiniSlideIn {
                    from { opacity: 0; transform: translate(-50%, 18px) scale(0.97); }
                    to { opacity: 1; transform: translate(-50%, 0) scale(1); }
                }
                @keyframes jellyhaMiniSlideInTop {
                    from { opacity: 0; transform: translate(-50%, -16px) scale(0.97); }
                    to { opacity: 1; transform: translate(-50%, 0) scale(1); }
                }
                .mini-progress-track {
                    position: absolute;
                    bottom: 6px;
                    left: 14px;
                    right: 14px;
                    height: 3.5px;
                    border-radius: 999px;
                    background: rgba(255, 255, 255, 0.14);
                    overflow: hidden;
                }
                .mini-progress-fill {
                    height: 100%;
                    border-radius: 999px;
                    background: var(--mini-progress-color, rgb(var(--mini-accent, 3, 169, 244)));
                    transition: width 0.35s ease, background 0.3s ease;
                }
                .mini-thumb-wrap {
                    position: relative;
                    width: 44px;
                    height: 44px;
                    border-radius: 8px;
                    overflow: hidden;
                    background: rgba(255, 255, 255, 0.1);
                    box-shadow: 0 4px 12px rgba(0, 0, 0, 0.35), inset 0 0 0 1px rgba(255, 255, 255, 0.14);
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    flex-shrink: 0;
                    color: rgba(255, 255, 255, 0.72);
                }
                .mini-thumb {
                    width: 100%;
                    height: 100%;
                    object-fit: cover;
                }
                .mini-eq {
                    position: absolute;
                    right: 4px;
                    bottom: 4px;
                    display: inline-flex;
                    align-items: flex-end;
                    gap: 1.5px;
                    height: 10px;
                    padding: 2px 3px;
                    border-radius: 4px;
                    background: rgba(12, 14, 20, 0.65);
                    backdrop-filter: blur(4px);
                }
                .mini-eq i {
                    display: block;
                    width: 2px;
                    border-radius: 1px;
                    background: var(--mini-progress-color, rgb(var(--mini-accent, 3, 169, 244)));
                    animation: jellyhaEqBounce 0.9s ease-in-out infinite alternate;
                }
                .mini-eq i:nth-child(1) { height: 4px; animation-delay: 0s; }
                .mini-eq i:nth-child(2) { height: 8px; animation-delay: 0.25s; }
                .mini-eq i:nth-child(3) { height: 5px; animation-delay: 0.5s; }
                @keyframes jellyhaEqBounce {
                    from { transform: scaleY(0.35); }
                    to { transform: scaleY(1); }
                }
                .mini-meta {
                    flex: 1;
                    min-width: 0;
                    display: flex;
                    flex-direction: column;
                    gap: 2px;
                }
                .mini-title {
                    font-size: 0.92rem;
                    font-weight: 600;
                    letter-spacing: -0.01em;
                    color: #ffffff;
                    white-space: nowrap;
                    overflow: hidden;
                    text-overflow: ellipsis;
                }
                .mini-subtitle {
                    font-size: 0.75rem;
                    color: rgba(255, 255, 255, 0.72);
                    white-space: nowrap;
                    overflow: hidden;
                    text-overflow: ellipsis;
                }
                .mini-actions {
                    display: flex;
                    align-items: center;
                    gap: 7px;
                    flex-shrink: 0;
                }
                .mini-play-wrap {
                    position: relative;
                    display: inline-flex;
                    align-items: center;
                    justify-content: center;
                }
                .mini-stop-ring {
                    position: absolute;
                    inset: -3px;
                    width: 40px;
                    height: 40px;
                    pointer-events: none;
                }
                .mini-btn {
                    display: inline-flex;
                    align-items: center;
                    justify-content: center;
                    width: 34px;
                    height: 34px;
                    border-radius: 50%;
                    border: 1px solid rgba(255, 255, 255, 0.14);
                    background: rgba(255, 255, 255, 0.1);
                    color: #ffffff;
                    cursor: pointer;
                    touch-action: none;
                    user-select: none;
                    -webkit-user-select: none;
                    transition: background 0.15s ease, transform 0.12s ease, border-color 0.15s ease;
                }
                .mini-btn:hover {
                    background: rgba(255, 255, 255, 0.2);
                    border-color: rgba(255, 255, 255, 0.24);
                    transform: translateY(-1px);
                }
                .mini-btn:active {
                    transform: scale(0.92);
                }
                .mini-btn ha-icon {
                    --mdc-icon-size: 19px;
                }
                .mini-skip-pill {
                    display: inline-flex;
                    align-items: center;
                    gap: 4px;
                    height: 30px;
                    padding: 0 10px;
                    border-radius: 999px;
                    border: 1px solid rgba(255, 255, 255, 0.24);
                    background: rgba(255, 255, 255, 0.14);
                    backdrop-filter: blur(8px);
                    color: #ffffff;
                    font-size: 0.72rem;
                    font-weight: 600;
                    cursor: pointer;
                    white-space: nowrap;
                    transition: background 0.15s ease;
                }
                .mini-skip-pill:hover {
                    background: rgba(255, 255, 255, 0.24);
                }
                .mini-skip-pill ha-icon {
                    --mdc-icon-size: 15px;
                }
                .mini-expand-hint {
                    display: inline-flex;
                    color: rgba(255, 255, 255, 0.5);
                }
                .mini-expand-hint ha-icon {
                    --mdc-icon-size: 18px;
                }
                .mini-sheet-scrim {
                    position: fixed;
                    inset: 0;
                    z-index: 1001;
                    background: ${MODAL_SCRIM_BACKGROUND};
                    backdrop-filter: ${MODAL_SCRIM_BLUR};
                    -webkit-backdrop-filter: ${MODAL_SCRIM_BLUR};
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    padding: 16px;
                    box-sizing: border-box;
                }
                .mini-sheet-wrap {
                    position: relative;
                    width: min(560px, 95vw);
                    max-height: 90vh;
                    overflow-y: auto;
                    border-radius: var(--ha-card-border-radius, 12px);
                    background: #14161f;
                    border: ${MODAL_SURFACE_BORDER};
                    box-shadow: ${MODAL_SURFACE_SHADOW};
                }
            </style>
        `;
    }

    private _syncPortal(): void {
        if (typeof document === 'undefined' || !this._config) return;
        const active = this._getActivePlayer();
        const useFloating = this._config.floating !== false;
        const showFloatingBar = useFloating && Boolean(active) && !this._expanded && !this._isEditMode();
        const showSheet = this._expanded && Boolean(this._expandedEntityId || active);

        if (!showFloatingBar && !showSheet) {
            if (this._portalContainer) {
                render(html``, this._portalContainer);
            }
            return;
        }

        this._ensurePortal();
        if (!this._portalContainer) return;

        const sheetEntity = this._expandedEntityId || active?.entity_id || '';

        const tpl = html`
            ${this._getPortalStyles()}
            ${showFloatingBar && active ? this._renderBarMarkup(active, true) : nothing}
            ${showSheet && sheetEntity
                ? html`
                    <div class="mini-sheet-scrim" @click=${this._closeExpanded}>
                        <div class="mini-sheet-wrap" @click=${(e: Event) => e.stopPropagation()}>
                            <div class="mini-sheet-card-host"></div>
                        </div>
                    </div>
                `
                : nothing}
        `;

        render(tpl, this._portalContainer);

        if (showSheet && sheetEntity) {
            const host = this._portalContainer.querySelector('.mini-sheet-card-host');
            if (host) {
                if (!this._expandedCardEl || this._expandedCardEl.dataset?.entity !== sheetEntity) {
                    host.innerHTML = '';
                    const el = document.createElement('jellyha-now-playing-card') as any;
                    el.dataset.entity = sheetEntity;
                    if (typeof el.setConfig === 'function') {
                        el.setConfig({
                            type: 'custom:jellyha-now-playing-card',
                            entity: sheetEntity,
                            show_background: true,
                            show_controls: true,
                            playing_display_mode: this._config.expanded_display_mode || 'card',
                            show_volume: this._config.show_volume ?? false,
                            ...(this._config.volume_entity ? { volume_entity: this._config.volume_entity } : {}),
                            show_volume_step_buttons: this._config.show_volume_step_buttons ?? true,
                            volume_step: this._config.volume_step ?? 5,
                            show_power_button: this._config.show_power_button ?? false,
                            ...(this._config.power_entity ? { power_entity: this._config.power_entity } : {}),
                            stop_on_power_off: this._config.stop_on_power_off ?? true,
                            show_transfer_button: this._config.show_transfer_button ?? true,
                            show_audio_track_selector: this._config.show_audio_track_selector ?? true,
                            show_skip_segment: this._config.show_skip_segment ?? true,
                            show_roulette: false,
                        });
                    }
                    el.hass = this.hass;
                    host.appendChild(el);
                    this._expandedCardEl = el;
                } else {
                    this._expandedCardEl.hass = this.hass;
                }
            }
        }
    }

    protected render(): TemplateResult | typeof nothing {
        if (!this._config) return nothing;

        const active = this._getActivePlayer();
        const isFloating = this._config.floating !== false;

        // In the Card Configuration Editor / Card Picker preview pane, render the actual
        // live bar (using the active player or a sample preview) so opacity/blur/glow changes
        // are visible in real time!
        if (this.preview) {
            const previewState: HassEntity = active || ({
                entity_id: this._config.entity || 'media_player.jellyha_preview',
                state: 'playing',
                attributes: {
                    title: 'Dune: Part Two',
                    year: 2024,
                    device_name: 'Living Room TV',
                    progress_percent: 42,
                    poster_dominant_rgb: [218, 134, 68],
                },
            } as unknown as HassEntity);
            return html`
                <ha-card class="inline-host">
                    ${this._renderBarMarkup(previewState, false)}
                </ha-card>
            `;
        }

        // In dashboard Edit Mode, show a clean in-card indicator so users can always edit the floating card
        if (isFloating) {
            if (this._isEditMode()) {
                return html`
                    <ha-card class="edit-placeholder">
                        <ha-icon icon="mdi:dock-bottom"></ha-icon>
                        <div class="edit-text">
                            <strong>JellyHA Floating Mini-Player</strong>
                            <span>
                                ${active
                                    ? `Active: ${(active.attributes as any)?.title || active.entity_id}`
                                    : `Docked ${this._config.position || 'bottom'} · Appears automatically while playing`}
                            </span>
                        </div>
                    </ha-card>
                `;
            }
            return nothing;
        }

        // Inline (non-floating) mode — always hidden when idle outside Edit Mode
        if (!active) {
            if (!this._isEditMode()) {
                return nothing;
            }
            return html`
                <ha-card class="edit-placeholder">
                    <ha-icon icon="mdi:television-play"></ha-icon>
                    <div class="edit-text">
                        <strong>JellyHA Mini-Player</strong>
                        <span>Hidden while idle · Appears automatically when playback starts</span>
                    </div>
                </ha-card>
            `;
        }

        return html`
            <ha-card class="inline-host">
                ${this._renderBarMarkup(active, false)}
            </ha-card>
        `;
    }

    static styles = css`
        :host {
            display: block;
        }
        ha-card.edit-placeholder {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 12px 14px;
            color: var(--primary-text-color);
        }
        ha-card.edit-placeholder ha-icon {
            color: var(--primary-color, #03a9f4);
            --mdc-icon-size: 22px;
            flex-shrink: 0;
        }
        .edit-text {
            display: flex;
            flex-direction: column;
            gap: 2px;
            min-width: 0;
        }
        .edit-text strong {
            font-size: 0.9rem;
        }
        .edit-text span {
            font-size: 0.78rem;
            color: var(--secondary-text-color);
        }
        ha-card.inline-host {
            overflow: hidden;
            padding: 0;
            background: transparent;
            border: none;
            box-shadow: none;
        }
        .mini-bar.inline {
            position: relative;
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 10px 14px 16px;
            border-radius: var(--ha-card-border-radius, 12px);
            background:
                radial-gradient(ellipse 65% 120% at 8% 50%, rgba(var(--mini-accent, 3, 169, 244), 0.24), transparent 65%),
                linear-gradient(180deg, rgba(255, 255, 255, 0.06) 0%, rgba(255, 255, 255, 0) 48%),
                rgba(16, 19, 28, var(--mini-bg-alpha, 0.68));
            backdrop-filter: blur(var(--mini-blur, 22px)) saturate(180%);
            -webkit-backdrop-filter: blur(var(--mini-blur, 22px)) saturate(180%);
            border: 1px solid rgba(255, 255, 255, 0.15);
            box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.18);
            color: #ffffff;
            cursor: pointer;
            overflow: hidden;
        }
        .mini-progress-track {
            position: absolute;
            bottom: 6px;
            left: 14px;
            right: 14px;
            height: 3.5px;
            border-radius: 999px;
            background: rgba(255, 255, 255, 0.14);
            overflow: hidden;
        }
        .mini-progress-fill {
            height: 100%;
            border-radius: 999px;
            background: var(--mini-progress-color, rgb(var(--mini-accent, 3, 169, 244)));
            transition: width 0.35s ease, background 0.3s ease;
        }
        .mini-thumb-wrap {
            position: relative;
            width: 44px;
            height: 44px;
            border-radius: 8px;
            overflow: hidden;
            background: rgba(255, 255, 255, 0.1);
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }
        .mini-thumb {
            width: 100%;
            height: 100%;
            object-fit: cover;
        }
        .mini-eq {
            position: absolute;
            right: 4px;
            bottom: 4px;
            display: inline-flex;
            align-items: flex-end;
            gap: 1.5px;
            height: 10px;
            padding: 2px 3px;
            border-radius: 4px;
            background: rgba(12, 14, 20, 0.65);
        }
        .mini-eq i {
            display: block;
            width: 2px;
            border-radius: 1px;
            background: rgb(var(--mini-accent, 3, 169, 244));
            animation: jellyhaEqBounce 0.9s ease-in-out infinite alternate;
        }
        .mini-eq i:nth-child(1) { height: 4px; animation-delay: 0s; }
        .mini-eq i:nth-child(2) { height: 8px; animation-delay: 0.25s; }
        .mini-eq i:nth-child(3) { height: 5px; animation-delay: 0.5s; }
        @keyframes jellyhaEqBounce {
            from { transform: scaleY(0.35); }
            to { transform: scaleY(1); }
        }
        .mini-meta {
            flex: 1;
            min-width: 0;
            display: flex;
            flex-direction: column;
            gap: 2px;
        }
        .mini-title {
            font-size: 0.92rem;
            font-weight: 600;
            letter-spacing: -0.01em;
            color: #ffffff;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .mini-subtitle {
            font-size: 0.75rem;
            color: rgba(255, 255, 255, 0.72);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .mini-actions {
            display: flex;
            align-items: center;
            gap: 7px;
            flex-shrink: 0;
        }
        .mini-play-wrap {
            position: relative;
            display: inline-flex;
            align-items: center;
            justify-content: center;
        }
        .mini-stop-ring {
            position: absolute;
            inset: -3px;
            width: 40px;
            height: 40px;
            pointer-events: none;
        }
        .mini-btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 34px;
            height: 34px;
            border-radius: 50%;
            border: 1px solid rgba(255, 255, 255, 0.14);
            background: rgba(255, 255, 255, 0.1);
            color: #ffffff;
            cursor: pointer;
            touch-action: none;
            user-select: none;
            -webkit-user-select: none;
        }
        .mini-skip-pill {
            display: inline-flex;
            align-items: center;
            gap: 4px;
            height: 30px;
            padding: 0 10px;
            border-radius: 999px;
            border: 1px solid rgba(255, 255, 255, 0.24);
            background: rgba(255, 255, 255, 0.14);
            color: #ffffff;
            font-size: 0.72rem;
            font-weight: 600;
            cursor: pointer;
        }
        .mini-expand-hint {
            display: inline-flex;
            color: rgba(255, 255, 255, 0.55);
        }
    `;
}

if (typeof window !== 'undefined') {
    (window as any).customCards = (window as any).customCards || [];
    if (!(window as any).customCards.some((c: any) => c.type === 'jellyha-mini-player-card')) {
        (window as any).customCards.push({
            type: 'jellyha-mini-player-card',
            name: 'JellyHA Floating Mini-Player',
            description: 'Compact 1-row floating playback bar that appears while playing and expands on tap',
            preview: true,
        });
    }
}
