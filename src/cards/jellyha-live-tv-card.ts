/**
 * JellyHA Live TV EPG ("On Now & Next") Card
 *
 * Displays Live TV channels from Jellyfin with live program progress,
 * "Up Next" schedule, category badges, search filtering, and 1-tap playback
 * to Browser Player, Chromecast, or native Jellyfin clients.
 */

import { LitElement, html, css, TemplateResult, nothing } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import {
    HomeAssistant,
    JellyHALiveTvCardConfig,
    LiveTvChannel,
    LiveTvProgram,
} from '../shared/types';
import { isSafeExternalUrl } from '../shared/safe-url';
import { showJellyHABrowserPlayer } from '../components/jellyha-browser-player';
import '../components/jellyha-browser-player';
import '../editors/jellyha-live-tv-editor';

interface GuideResponse {
    channels: LiveTvChannel[];
    total_channels: number;
    epg_channels: number;
    fetched_at: string;
    entry_id: string;
}

export function computeProgramProgress(
    program: LiveTvProgram | null | undefined,
    nowMs: number = Date.now()
): { percent: number; remainingMinutes: number } | null {
    if (!program?.start_date || !program?.end_date) return null;
    const startMs = Date.parse(program.start_date);
    const endMs = Date.parse(program.end_date);
    if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) {
        return null;
    }
    const total = endMs - startMs;
    const elapsed = Math.max(0, Math.min(total, nowMs - startMs));
    const percent = Math.round((elapsed / total) * 100);
    const remainingMinutes = Math.max(0, Math.ceil((endMs - nowMs) / 60000));
    return { percent, remainingMinutes };
}

export function formatProgramTime(iso: string | null | undefined, locale?: string): string {
    if (!iso) return '';
    const ms = Date.parse(iso);
    if (!Number.isFinite(ms)) return '';
    try {
        return new Date(ms).toLocaleTimeString(locale || undefined, {
            hour: '2-digit',
            minute: '2-digit',
        });
    } catch {
        return '';
    }
}

@customElement('jellyha-live-tv-card')
export class JellyHALiveTvCard extends LitElement {
    @property({ attribute: false }) public hass!: HomeAssistant;
    @state() private _config!: JellyHALiveTvCardConfig;
    @state() private _channels: LiveTvChannel[] = [];
    @state() private _loading: boolean = false;
    @state() private _error: string | null = null;
    @state() private _searchQuery: string = '';
    @state() private _nowMs: number = Date.now();
    @state() private _playingChannelId: string | null = null;
    @state() private _entryId: string | null = null;

    private _fetchTimer: number | null = null;
    private _tickTimer: number | null = null;
    private _hasLoadedOnce: boolean = false;

    public setConfig(config: JellyHALiveTvCardConfig): void {
        if (!config) {
            throw new Error('Invalid configuration');
        }
        const prevKey = this._config
            ? `${this._config.entity}|${this._config.hours_ahead}|${this._config.favorites_only}`
            : '';
        this._config = {
            title: 'Live TV',
            layout: 'list',
            hours_ahead: 4,
            favorites_only: false,
            show_epg_only: false,
            show_next: true,
            show_progress: true,
            show_channel_number: true,
            show_search: false,
            max_channels: 0,
            refresh_interval: 120,
            playback_target: 'browser',
            ...config,
        };
        const nextKey = `${this._config.entity}|${this._config.hours_ahead}|${this._config.favorites_only}`;
        if (this.hass && prevKey !== nextKey) {
            this._fetchGuide(false);
        }
    }

    public static getConfigElement(): HTMLElement {
        return document.createElement('jellyha-live-tv-editor');
    }

    public static getStubConfig(hass: HomeAssistant): Partial<JellyHALiveTvCardConfig> {
        const states = hass?.states || {};
        const entity =
            Object.keys(states).find((e) => e.startsWith('sensor.') && e.endsWith('_live_tv_channels'))
            || Object.keys(states).find((e) => e.startsWith('sensor.jellyha') && e.endsWith('_library'))
            || '';
        return {
            entity,
            title: 'Live TV',
            layout: 'list',
            show_next: true,
            show_progress: true,
            playback_target: 'browser',
        };
    }

    public getCardSize(): number {
        return Math.max(3, Math.min(8, Math.ceil((this._channels.length || 4) / 2)));
    }

    public connectedCallback(): void {
        super.connectedCallback();
        this._startTimers();
        if (this.hass && this._config && !this._hasLoadedOnce) {
            this._fetchGuide(false);
        }
    }

    public disconnectedCallback(): void {
        super.disconnectedCallback();
        this._stopTimers();
    }

    protected updated(changedProps: Map<string, unknown>): void {
        if (changedProps.has('hass') && this.hass && this._config && !this._hasLoadedOnce) {
            this._fetchGuide(false);
        }
    }

    private _startTimers(): void {
        this._stopTimers();
        const refreshMs = Math.max(30, this._config?.refresh_interval ?? 120) * 1000;
        this._fetchTimer = globalThis.setInterval(() => {
            if (this.hass && this._config) {
                this._fetchGuide(false);
            }
        }, refreshMs) as unknown as number;
        this._tickTimer = globalThis.setInterval(() => {
            this._nowMs = Date.now();
        }, 30000) as unknown as number;
    }

    private _stopTimers(): void {
        if (this._fetchTimer !== null) {
            globalThis.clearInterval(this._fetchTimer);
            this._fetchTimer = null;
        }
        if (this._tickTimer !== null) {
            globalThis.clearInterval(this._tickTimer);
            this._tickTimer = null;
        }
    }

    private _resolveEntityId(): string | undefined {
        if (this._config?.entity) return this._config.entity;
        const states = this.hass?.states || {};
        return (
            Object.keys(states).find((e) => e.startsWith('sensor.') && e.endsWith('_live_tv_channels'))
            || Object.keys(states).find((e) => e.startsWith('sensor.jellyha') && e.endsWith('_library'))
        );
    }

    private async _fetchGuide(forceRefresh: boolean): Promise<void> {
        if (!this.hass || !this._config) return;
        this._loading = true;
        this._error = null;
        this._hasLoadedOnce = true;

        try {
            const payload: Record<string, unknown> = {
                type: 'jellyha/get_live_tv_guide',
                hours_ahead: this._config.hours_ahead ?? 4,
                favorites_only: Boolean(this._config.favorites_only),
                force_refresh: forceRefresh,
            };
            const entityId = this._resolveEntityId();
            if (entityId) {
                payload.entity_id = entityId;
            }
            const res = await this.hass.callWS<GuideResponse>(payload);
            this._channels = Array.isArray(res?.channels) ? res.channels : [];
            this._entryId = res?.entry_id || null;
            this._nowMs = Date.now();
        } catch (err: any) {
            this._error = err?.message || 'Failed to load Live TV guide';
        } finally {
            this._loading = false;
        }
    }

    private _getFilteredChannels(): LiveTvChannel[] {
        let list = this._channels;
        if (this._config?.show_epg_only) {
            list = list.filter((ch) => Boolean(ch.current_program));
        }
        const q = this._searchQuery.trim().toLowerCase();
        if (q) {
            list = list.filter((ch) => {
                const hay = [
                    ch.name,
                    ch.number || '',
                    ch.current_program?.name || '',
                    ch.next_program?.name || '',
                ]
                    .join(' ')
                    .toLowerCase();
                return hay.includes(q);
            });
        }
        const max = this._config?.max_channels ?? 0;
        if (max > 0) {
            list = list.slice(0, max);
        }
        return list;
    }

    private async _playChannel(channel: LiveTvChannel): Promise<void> {
        if (!this.hass || this._playingChannelId === channel.id) return;
        this._playingChannelId = channel.id;
        const target = this._config?.playback_target || 'browser';

        try {
            if (target === 'cast' && this._config?.cast_device) {
                await this.hass.callService('jellyha', 'play_on_chromecast', {
                    entity_id: this._config.cast_device,
                    item_id: channel.id,
                    ...(this._entryId ? { config_entry_id: this._entryId } : {}),
                });
            } else if (target === 'client' && this._config?.client_device) {
                await this.hass.callService('jellyha', 'play_on_client', {
                    entity_id: this._config.client_device,
                    item_id: channel.id,
                    ...(this._entryId ? { config_entry_id: this._entryId } : {}),
                });
            } else {
                await this._openBrowserPlayer(channel);
            }
        } catch (err) {
            console.warn('[JellyHA Live TV] Playback failed:', err);
        } finally {
            globalThis.setTimeout(() => {
                if (this._playingChannelId === channel.id) {
                    this._playingChannelId = null;
                }
            }, 600);
        }
    }

    private async _openBrowserPlayer(channel: LiveTvChannel): Promise<void> {
        await showJellyHABrowserPlayer({
            hass: this.hass,
            item: {
                id: channel.id,
                name: channel.current_program?.name
                    ? `${channel.name} — ${channel.current_program.name}`
                    : channel.name,
                type: 'TvChannel',
                poster_url: channel.logo_url || '',
            } as any,
            configEntryId: this._entryId || undefined,
            serverEntityId: this._resolveEntityId(),
            liveTvChannel: channel,
        });
    }

    private _renderProgramBadges(prog: LiveTvProgram): TemplateResult | typeof nothing {
        const badges: Array<{ label: string; cls: string }> = [];
        if (prog.is_live) badges.push({ label: 'LIVE', cls: 'badge-live' });
        if (prog.is_sports) badges.push({ label: 'SPORTS', cls: 'badge-sports' });
        if (prog.is_movie) badges.push({ label: 'MOVIE', cls: 'badge-movie' });
        if (prog.is_news) badges.push({ label: 'NEWS', cls: 'badge-news' });
        if (prog.is_kids) badges.push({ label: 'KIDS', cls: 'badge-kids' });
        if (badges.length === 0) return nothing;

        return html`
            <span class="program-badges">
                ${badges.slice(0, 2).map(
                    (b) => html`<span class="program-badge ${b.cls}">${b.label}</span>`
                )}
            </span>
        `;
    }

    private _renderChannelLogo(channel: LiveTvChannel): TemplateResult {
        const rawLogo = (channel.logo_url || '').trim();
        const safeLogo = rawLogo && (rawLogo.startsWith('/') || isSafeExternalUrl(rawLogo)) ? rawLogo : '';
        if (safeLogo) {
            return html`
                <div class="channel-logo-wrap">
                    <img class="channel-logo" src=${safeLogo} alt=${channel.name} loading="lazy" />
                </div>
            `;
        }
        const initials = channel.name
            .split(/\s+/)
            .slice(0, 2)
            .map((w) => w[0] || '')
            .join('')
            .toUpperCase();
        return html`
            <div class="channel-logo-wrap fallback">
                <span>${initials || 'TV'}</span>
            </div>
        `;
    }

    private _renderChannelItem(channel: LiveTvChannel): TemplateResult {
        const locale = this.hass?.locale?.language || this.hass?.language;
        const curr = channel.current_program;
        const next = channel.next_program;
        const progress = this._config.show_progress !== false
            ? computeProgramProgress(curr, this._nowMs)
            : null;
        const isPlaying = this._playingChannelId === channel.id;

        const startStr = formatProgramTime(curr?.start_date, locale);
        const endStr = formatProgramTime(curr?.end_date, locale);
        const nextTimeStr = formatProgramTime(next?.start_date, locale);

        return html`
            <div
                class="channel-item ${curr ? 'has-epg' : 'no-epg'} ${isPlaying ? 'launching' : ''}"
                role="button"
                tabindex="0"
                @click=${() => this._playChannel(channel)}
                @keydown=${(e: KeyboardEvent) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        this._playChannel(channel);
                    }
                }}
            >
                ${this._renderChannelLogo(channel)}

                <div class="channel-body">
                    <div class="channel-top">
                        ${this._config.show_channel_number !== false && channel.number
                            ? html`<span class="channel-num">${channel.number}</span>`
                            : nothing}
                        <span class="channel-name">${channel.name}</span>
                        ${curr ? this._renderProgramBadges(curr) : nothing}
                    </div>

                    ${curr
                        ? html`
                            <div class="program-now">
                                <span class="program-title">${curr.name}</span>
                                ${startStr && endStr
                                    ? html`<span class="program-time">${startStr}–${endStr}</span>`
                                    : nothing}
                            </div>
                            ${progress
                                ? html`
                                    <div class="progress-row">
                                        <div class="progress-track">
                                            <div
                                                class="progress-fill"
                                                style="width: ${progress.percent}%"
                                            ></div>
                                        </div>
                                        <span class="progress-rem">${progress.remainingMinutes}m left</span>
                                    </div>
                                `
                                : nothing}
                            ${this._config.show_next !== false && next
                                ? html`
                                    <div class="program-next">
                                        <span class="next-label">Next${nextTimeStr ? ` ${nextTimeStr}` : ''}</span>
                                        <span class="next-title">${next.name}</span>
                                    </div>
                                `
                                : nothing}
                        `
                        : html`
                            <div class="program-empty">Live channel · Tap to watch</div>
                        `}
                </div>

                <div class="play-pill" aria-hidden="true">
                    <ha-icon icon=${isPlaying ? 'mdi:loading' : 'mdi:play'}></ha-icon>
                </div>
            </div>
        `;
    }

    protected render(): TemplateResult {
        if (!this._config) return html``;

        const channels = this._getFilteredChannels();
        const layout = this._config.layout === 'grid' ? 'grid' : 'list';
        const onAirCount = this._channels.filter((c) => Boolean(c.current_program)).length;

        return html`
            <ha-card>
                <div class="card-header">
                    <div class="header-left">
                        <ha-icon class="header-icon" icon="mdi:television-guide"></ha-icon>
                        <span class="header-title">${this._config.title || 'Live TV'}</span>
                        ${this._channels.length > 0
                            ? html`
                                <span class="header-pill">
                                    ${onAirCount > 0
                                        ? `${onAirCount} EPG · ${this._channels.length} ch`
                                        : `${this._channels.length} channels`}
                                </span>
                            `
                            : nothing}
                    </div>
                    <button
                        type="button"
                        class="refresh-btn ${this._loading ? 'spinning' : ''}"
                        title="Refresh TV Guide"
                        aria-label="Refresh TV Guide"
                        @click=${() => this._fetchGuide(true)}
                    >
                        <ha-icon icon="mdi:refresh"></ha-icon>
                    </button>
                </div>

                ${this._config.show_search
                    ? html`
                        <div class="search-bar">
                            <ha-icon icon="mdi:magnify"></ha-icon>
                            <input
                                type="text"
                                placeholder="Search channels or shows..."
                                .value=${this._searchQuery}
                                @input=${(e: Event) => {
                                    this._searchQuery = (e.target as HTMLInputElement).value;
                                }}
                            />
                            ${this._searchQuery
                                ? html`
                                    <button
                                        type="button"
                                        class="clear-btn"
                                        aria-label="Clear search"
                                        @click=${() => {
                                            this._searchQuery = '';
                                        }}
                                    >
                                        <ha-icon icon="mdi:close"></ha-icon>
                                    </button>
                                `
                                : nothing}
                        </div>
                    `
                    : nothing}

                ${this._error
                    ? html`<div class="state-box error">${this._error}</div>`
                    : this._loading && this._channels.length === 0
                        ? html`<div class="state-box">Loading Live TV guide...</div>`
                        : channels.length === 0
                            ? html`<div class="state-box">No Live TV channels found.</div>`
                            : html`
                                <div class="channels-container layout-${layout}">
                                    ${channels.map((ch) => this._renderChannelItem(ch))}
                                </div>
                            `}
            </ha-card>
        `;
    }

    static styles = css`
        ha-card {
            padding: 14px 16px;
            overflow: hidden;
        }
        .card-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
            margin-bottom: 12px;
        }
        .header-left {
            display: flex;
            align-items: center;
            gap: 8px;
            min-width: 0;
        }
        .header-icon {
            color: var(--primary-color, #03a9f4);
            --mdc-icon-size: 20px;
            flex-shrink: 0;
        }
        .header-title {
            font-size: 1.05rem;
            font-weight: 600;
            color: var(--primary-text-color);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .header-pill {
            font-size: 0.72rem;
            font-weight: 600;
            padding: 2px 8px;
            border-radius: 999px;
            background: rgba(127, 127, 127, 0.16);
            color: var(--secondary-text-color);
            white-space: nowrap;
        }
        .refresh-btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 30px;
            height: 30px;
            border: none;
            border-radius: 50%;
            background: transparent;
            color: var(--secondary-text-color);
            cursor: pointer;
            transition: background 0.15s ease, color 0.15s ease;
        }
        .refresh-btn:hover {
            background: rgba(127, 127, 127, 0.16);
            color: var(--primary-text-color);
        }
        .refresh-btn.spinning ha-icon {
            animation: spin 0.9s linear infinite;
        }
        @keyframes spin {
            to {
                transform: rotate(360deg);
            }
        }
        .search-bar {
            display: flex;
            align-items: center;
            gap: 8px;
            padding: 6px 10px;
            margin-bottom: 12px;
            border-radius: 10px;
            background: rgba(127, 127, 127, 0.12);
            color: var(--secondary-text-color);
        }
        .search-bar ha-icon {
            --mdc-icon-size: 18px;
            flex-shrink: 0;
        }
        .search-bar input {
            flex: 1;
            min-width: 0;
            border: none;
            outline: none;
            background: transparent;
            color: var(--primary-text-color);
            font: inherit;
            font-size: 0.88rem;
        }
        .clear-btn {
            display: inline-flex;
            border: none;
            background: transparent;
            color: var(--secondary-text-color);
            cursor: pointer;
            padding: 0;
        }
        .channels-container.layout-list {
            display: flex;
            flex-direction: column;
            gap: 8px;
        }
        .channels-container.layout-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
            gap: 10px;
        }
        .channel-item {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 10px 12px;
            border-radius: 12px;
            background: rgba(127, 127, 127, 0.08);
            border: 1px solid rgba(127, 127, 127, 0.14);
            cursor: pointer;
            transition: background 0.15s ease, border-color 0.15s ease, transform 0.12s ease;
        }
        .channel-item:hover,
        .channel-item:focus-visible {
            background: rgba(127, 127, 127, 0.15);
            border-color: var(--primary-color, #03a9f4);
            outline: none;
        }
        .channel-item:active {
            transform: scale(0.99);
        }
        .channel-logo-wrap {
            width: 44px;
            height: 44px;
            border-radius: 10px;
            background: rgba(0, 0, 0, 0.25);
            display: flex;
            align-items: center;
            justify-content: center;
            overflow: hidden;
            flex-shrink: 0;
            padding: 4px;
            box-sizing: border-box;
        }
        .channel-logo-wrap.fallback {
            font-size: 0.8rem;
            font-weight: 700;
            color: var(--secondary-text-color);
        }
        .channel-logo {
            max-width: 100%;
            max-height: 100%;
            object-fit: contain;
        }
        .channel-body {
            flex: 1;
            min-width: 0;
            display: flex;
            flex-direction: column;
            gap: 3px;
        }
        .channel-top {
            display: flex;
            align-items: center;
            gap: 6px;
            min-width: 0;
        }
        .channel-num {
            font-size: 0.7rem;
            font-weight: 700;
            padding: 1px 6px;
            border-radius: 6px;
            background: rgba(127, 127, 127, 0.2);
            color: var(--secondary-text-color);
            flex-shrink: 0;
        }
        .channel-name {
            font-size: 0.84rem;
            font-weight: 600;
            color: var(--secondary-text-color);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .program-badges {
            display: inline-flex;
            gap: 4px;
            flex-shrink: 0;
        }
        .program-badge {
            font-size: 0.62rem;
            font-weight: 700;
            letter-spacing: 0.04em;
            padding: 1px 5px;
            border-radius: 4px;
            color: #fff;
        }
        .badge-live {
            background: #e53935;
        }
        .badge-sports {
            background: #2e7d32;
        }
        .badge-movie {
            background: #7b1fa2;
        }
        .badge-news {
            background: #1565c0;
        }
        .badge-kids {
            background: #ef6c00;
        }
        .program-now {
            display: flex;
            align-items: baseline;
            justify-content: space-between;
            gap: 8px;
            min-width: 0;
        }
        .program-title {
            font-size: 0.94rem;
            font-weight: 600;
            color: var(--primary-text-color);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .program-time {
            font-size: 0.72rem;
            color: var(--secondary-text-color);
            white-space: nowrap;
            flex-shrink: 0;
        }
        .progress-row {
            display: flex;
            align-items: center;
            gap: 8px;
            margin-top: 2px;
        }
        .progress-track {
            flex: 1;
            height: 4px;
            border-radius: 999px;
            background: rgba(127, 127, 127, 0.24);
            overflow: hidden;
        }
        .progress-fill {
            height: 100%;
            border-radius: 999px;
            background: var(--primary-color, #03a9f4);
            transition: width 0.3s ease;
        }
        .progress-rem {
            font-size: 0.7rem;
            color: var(--secondary-text-color);
            white-space: nowrap;
        }
        .program-next {
            display: flex;
            align-items: center;
            gap: 6px;
            font-size: 0.76rem;
            color: var(--secondary-text-color);
            min-width: 0;
            margin-top: 1px;
        }
        .next-label {
            font-weight: 600;
            opacity: 0.85;
            flex-shrink: 0;
        }
        .next-title {
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .program-empty {
            font-size: 0.82rem;
            color: var(--secondary-text-color);
            opacity: 0.75;
        }
        .play-pill {
            width: 30px;
            height: 30px;
            border-radius: 50%;
            background: rgba(127, 127, 127, 0.14);
            display: flex;
            align-items: center;
            justify-content: center;
            color: var(--primary-text-color);
            flex-shrink: 0;
            transition: background 0.15s ease, color 0.15s ease;
        }
        .channel-item:hover .play-pill {
            background: var(--primary-color, #03a9f4);
            color: #fff;
        }
        .channel-item.launching .play-pill ha-icon {
            animation: spin 0.8s linear infinite;
        }
        .play-pill ha-icon {
            --mdc-icon-size: 18px;
        }
        .state-box {
            padding: 20px 12px;
            text-align: center;
            font-size: 0.9rem;
            color: var(--secondary-text-color);
        }
        .state-box.error {
            color: var(--error-color, #ef5350);
        }
    `;
}

if (typeof window !== 'undefined') {
    (window as any).customCards = (window as any).customCards || [];
    if (!(window as any).customCards.some((c: any) => c.type === 'jellyha-live-tv-card')) {
        (window as any).customCards.push({
            type: 'jellyha-live-tv-card',
            name: 'JellyHA Live TV Card',
            description: 'Live TV channel guide with On Now, Up Next, live progress, and 1-tap playback',
            preview: true,
        });
    }
}
