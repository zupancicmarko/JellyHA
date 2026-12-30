import { LitElement, html, TemplateResult, css, PropertyValues, nothing } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import {
    HomeAssistant,
    HassEntity,
    JellyHANowPlayingCardConfig,
    NowPlayingSensorData,
    MediaItem,
    PlayTarget
} from '../shared/types';
import { localize } from '../shared/localize';
import {
    formatRuntime,
    addImageParams,
    getScriptDefaultName,
    resolveNowPlayingMetadataItems,
    resolveNowPlayingSessionItems,
} from '../shared/utils';
import { extractDominantColor } from '../shared/color-utils';
import {
    resolvePowerState,
    callPowerAction,
    resolveTargetPowerEntity,
    resolveVolumeState,
    setVolumeLevel,
    stepVolume,
    toggleMute,
    resolveInstanceSensorBase
} from '../shared/power-volume-helpers';
import { sharedMetaRowStyles } from '../styles/jellyha-shared-styles';
import { JellyHAItemDetailsModal } from '../components/jellyha-item-details-modal';
import { showJellyHARouletteModal, resumeJellyHARouletteModal } from '../components/jellyha-roulette-modal';

// Import editor and modals for side effects
import '../editors/jellyha-now-playing-editor';
import '../components/jellyha-item-details-modal';
import '../components/jellyha-roulette-modal';
import '../components/jellyha-browser-player';

// Register card in the custom cards array
if (typeof window !== 'undefined') {
    window.customCards = window.customCards || [];
    if (!window.customCards.some(card => card.type === 'jellyha-now-playing-card')) {
        window.customCards.push({
            type: 'jellyha-now-playing-card',
            name: 'JellyHA Now Playing',
            description: 'Display currently playing media from Jellyfin',
            preview: true,
        });
    }
}

@customElement('jellyha-now-playing-card')
export class JellyHANowPlayingCard extends LitElement {
    @property({ attribute: false }) public hass!: HomeAssistant;
    @state() private _config!: JellyHANowPlayingCardConfig;
    @state() private _rewindActive: boolean = false;
    @state() private _overflowState: number = 0; // 0=All, 1=Hide client line, 2=Hide genres, 3=Hide meta row, 4=Hide subtitle
    @state() private _dominantColor: string = 'var(--primary-color)';
    @state() private _longPressProgress: number = 0;
    @state() private _stopPulse: boolean = false;
    @state() private _isDragging: boolean = false;
    @state() private _dragPercentage: number = 0;
    @state() private _optimisticSeekPercent: number | null = null;
    @state() private _optimisticPaused: boolean | null = null;
    @state() private _isSeeking: boolean = false;
    @state() private _powerActivating: boolean = false;
    @state() private _skippingSegment: boolean = false;
    @state() private _transferMenuOpen: boolean = false;
    @state() private _transferringTarget: string | null = null;
    @state() private _transferError: string | null = null;
    @state() private _selectingAudioMode: string | null = null;
    @state() private _isVolumeDragging: boolean = false;
    @state() private _dragVolumePercent: number | null = null;
    @state() private _optimisticVolume: Record<string, number> = {};
    @state() private _idleItems: MediaItem[] = [];
    @state() private _currentIdleIndex: number = 0;
    @state() private _prevIdleIndex: number | null = null;
    private _rouletteItemsCache: { fetchedAt: number; items: MediaItem[] } | null = null;
    private _detailsModal: JellyHAItemDetailsModal | null = null;
    @state() private _idleFadeOut: boolean = false;
    private _lastHapticVolumeTick: number = 0;
    private _idleTimer?: number;
    private _fetchingIdleItems: boolean = false;
    private _visibilityHandler?: () => void;
    private _optimisticSeekTimer?: any;
    private _optimisticPausedTimer?: any;
    private _optimisticPausedPosition: number | null = null;
    private _optimisticVolumeTimers: Record<string, any> = {};
    private _optimisticBaseVolume: Record<string, number> = {};
    private _seekingTimer?: any;
    private _lastActiveStateObj?: HassEntity;
    private _longPressRaf: number | null = null;
    private _longPressConsumed: boolean = false;
    private _resizeObserver?: ResizeObserver;
    private _layoutCheckRaf: number | null = null;
    private _progressTimer?: number;

    private _cachedBackdropUrl: string | undefined;
    private _cachedItemId: string | undefined;
    private _cachedColorItemId: string | undefined;
    private _optimisticFavorites: Record<string, boolean> = {};
    private _resolvedImages: Record<string, { seriesImageUrl?: string; episodeImageUrl?: string }> = {};
    private _fetchingImageKey: string | null = null;
    private _resolvedMetadata: Record<string, any> = {};
    private _fetchingMetadataId: string | null = null;

    public setConfig(config: JellyHANowPlayingCardConfig): void {
        const showPowerBtn = config.show_power_button ?? config.show_power ?? true;
        const showVol = config.show_volume ?? (Boolean(config.volume_entity));
        this._config = {
            show_title: true,
            show_subtitle: true,
            show_media_type_badge: true,
            badge_style: 'poster',
            show_year: true,
            show_client: true,
            show_device_name: false,
            show_user: true,
            show_time: false,
            show_background: true,
            show_genres: true,
            show_ratings: true,
            show_runtime: true,
            use_series_image: false,
            show_controls: true,
            idle_backdrop_cycle: false,
            idle_cycle_interval: 20,
            idle_display_mode: 'backdrop',
            idle_media_type: 'both',
            stop_on_power_off: true,
            show_volume_step_buttons: true,
            volume_step: 5,
            show_skip_segment: true,
            show_transfer_button: true,
            ...config,
            show_power_button: showPowerBtn,
            show_volume: showVol,
        };
    }

    public static getConfigElement(): HTMLElement {
        return document.createElement('jellyha-now-playing-editor');
    }

    public static getStubConfig(hass: HomeAssistant): Partial<JellyHANowPlayingCardConfig> {
        const entities = Object.keys(hass.states);
        const entity = entities.find((e) => e.startsWith('media_player.jellyha_') && !e.includes('_library_browser') && !e.endsWith('_browser'))
            || '';
        return {
            entity,
            show_title: true,
            show_subtitle: true,
            show_media_type_badge: true,
            badge_style: 'poster',
            show_year: true,
            show_client: true,
            show_device_name: false,
            show_user: true,
            show_time: false,
            show_background: true,
            show_genres: true,
            show_ratings: true,
            show_runtime: true,
            use_series_image: false,
            show_controls: true,
            idle_backdrop_cycle: false,
            idle_cycle_interval: 20,
            idle_display_mode: 'backdrop',
            idle_media_type: 'both',
        };
    }

    public getCardSize(): number {
        return 3;
    }

    public getLayoutOptions() {
        return {
            grid_rows: 3,
            grid_columns: 12,
        };
    }

    public getGridOptions() {
        return {
            columns: 12,
            rows: 3,
            min_columns: 6,
            min_rows: 2
        };
    }

    protected render(): TemplateResult {
        if (!this.hass || !this._config) {
            return html``;
        }

        const entityId = this._config.entity;
        if (!entityId) {
            return this._renderError('Please configure a JellyHA Now Playing entity');
        }

        const rawStateObj = this.hass.states[entityId];
        if (!rawStateObj) {
            return this._renderError(localize(this.hass.locale?.language || this.hass.language, 'entity_not_found') || 'Entity not found');
        }

        const isMediaPlayer = entityId.startsWith('media_player.');
        const rawAttributes = rawStateObj.attributes as unknown as NowPlayingSensorData;
        const rawIsPlaying = isMediaPlayer
            ? (rawStateObj.state === 'playing' || rawStateObj.state === 'paused' || rawStateObj.state === 'buffering' || !!rawAttributes.item_id)
            : !!rawAttributes.item_id;

        if (rawIsPlaying) {
            this._lastActiveStateObj = rawStateObj;
        }

        const isPlaying = rawIsPlaying || (this._isSeeking && !!this._lastActiveStateObj);

        if (!isPlaying) {
            if (this._config.idle_backdrop_cycle) {
                return this._renderIdleShowcase();
            }
            this._stopIdleTimer();
            return this._renderEmpty();
        }

        // Active playback: stop idle timer if it was running
        this._stopIdleTimer();

        // Use last active state snapshot if device is temporarily buffering/idle during seek
        const stateObj = (!rawIsPlaying && this._isSeeking && this._lastActiveStateObj)
            ? this._lastActiveStateObj
            : rawStateObj;
        const attributes = stateObj.attributes as unknown as NowPlayingSensorData;

        // Extract Jellyfin item ID (or HLS proxy token) and enrich missing metadata for generic media players (like Chromecast)
        const itemId = this._extractItemId(stateObj);
        const hlsToken = !itemId ? this._extractHlsToken(stateObj) : null;
        const metadataKey = itemId || hlsToken;
        if (metadataKey && !this._resolvedMetadata[metadataKey] && (!attributes.community_rating || !attributes.year || !attributes.genres || !attributes.media_type || !(stateObj.attributes as any).entity_picture)) {
            if (itemId) {
                this._fetchMissingMetadata(itemId);
            } else if (hlsToken) {
                this._fetchMissingMetadataByHlsToken(hlsToken);
            }
        }
        const cachedItem = metadataKey ? this._resolvedMetadata[metadataKey] : null;

        const durationSeconds = this._getDurationSeconds(stateObj);
        const currentPositionSeconds = this._getCurrentPositionSeconds(stateObj);

        let progressPercent = 0;
        if (this._optimisticSeekPercent !== null) {
            progressPercent = this._optimisticSeekPercent;
        } else if (durationSeconds > 0) {
            progressPercent = Math.min(100, Math.max(0, (currentPositionSeconds / durationSeconds) * 100));
        } else if (typeof attributes.progress_percent === 'number') {
            progressPercent = attributes.progress_percent;
        }

        const displayPositionSeconds = this._isDragging && durationSeconds > 0
            ? (this._dragPercentage / 100) * durationSeconds
            : (this._optimisticSeekPercent !== null && durationSeconds > 0)
                ? (this._optimisticSeekPercent / 100) * durationSeconds
                : currentPositionSeconds;

        const curProgress = this._isDragging ? this._dragPercentage : progressPercent;
        const handleOffset = this._isDragging ? 8 : 6;
        const handleLeft = `calc(${curProgress}% + (50 - ${curProgress}) * ${(handleOffset * 2) / 100}px)`;

        // Resolve images (handling both Jellyfin entities and generic media players like Chromecast)
        const { seriesImageUrl, episodeImageUrl } = this._resolveImages(stateObj, cachedItem);

        // Use series image if configured and available, otherwise use episode/movie image
        const rawImageUrl = this._config.use_series_image && seriesImageUrl
            ? seriesImageUrl
            : (episodeImageUrl || attributes.image_url || (stateObj.attributes as any).entity_picture || cachedItem?.poster_url);
        const imageUrl = rawImageUrl;

        // Cache backdrop URL to prevent flicker - update when item, series image toggle, or signed URL changes
        const currentItemId = itemId || attributes.item_id || (stateObj.attributes as any).media_content_id;
        const rawBackdropUrl = attributes.backdrop_url || cachedItem?.backdrop_url || rawImageUrl;
        const nextBackdropUrl = rawBackdropUrl ? addImageParams(rawBackdropUrl, 640) : undefined;
        const backdropCacheKey = `${currentItemId}_${this._config.use_series_image ? 'series' : 'item'}`;
        if (backdropCacheKey !== this._cachedItemId || (nextBackdropUrl && nextBackdropUrl !== this._cachedBackdropUrl)) {
            this._cachedItemId = backdropCacheKey;
            this._cachedBackdropUrl = nextBackdropUrl;
        }

        // Extract dominant color when item, series image toggle, or image URL changes
        const colorCacheKey = `${backdropCacheKey}_${imageUrl || ''}`;
        if (colorCacheKey !== this._cachedColorItemId && imageUrl) {
            this._cachedColorItemId = colorCacheKey;
            this._extractDominantColor(addImageParams(imageUrl, 80));
        }

        const backdropUrl = this._cachedBackdropUrl;
        const showBackground = this._config.show_background !== false && backdropUrl;
        const serverIsPaused = isMediaPlayer ? stateObj.state === 'paused' : Boolean(attributes.is_paused);
        const isPaused = this._optimisticPaused !== null ? this._optimisticPaused : serverIsPaused;

        const rawMediaType = attributes.media_type || (cachedItem?.type ? cachedItem.type : null) || (stateObj.attributes as any).media_content_type || '';
        const mediaType = rawMediaType.toLowerCase();
        const isMusic = mediaType === 'audio' || mediaType === 'music';

        let displayTitle = attributes.title || (stateObj.attributes as any).media_title || cachedItem?.name || '';
        const showSubtitle = this._config.show_subtitle !== false;
        const seriesTitle = attributes.series_title || (stateObj.attributes as any).media_series_title || cachedItem?.series_name || '';
        const subtitle = showSubtitle ? (attributes.artist_name || (stateObj.attributes as any).media_artist || seriesTitle || cachedItem?.artist_name || '') : '';

        const effectiveYear = attributes.year ?? cachedItem?.year;
        const yearStr = (this._config.show_year !== false && effectiveYear) ? String(effectiveYear) : '';

        // Media type badge text
        const rawSeason = attributes.season !== undefined && attributes.season !== null ? attributes.season : ((stateObj.attributes as any).media_season !== undefined && (stateObj.attributes as any).media_season !== null ? (stateObj.attributes as any).media_season : cachedItem?.season);
        const rawEpisode = attributes.episode !== undefined && attributes.episode !== null ? attributes.episode : ((stateObj.attributes as any).media_episode !== undefined && (stateObj.attributes as any).media_episode !== null ? (stateObj.attributes as any).media_episode : cachedItem?.episode);
        const numSeason = Number(rawSeason);
        const numEpisode = Number(rawEpisode);
        const hasValidEp = rawSeason != null && rawEpisode != null && !isNaN(numSeason) && !isNaN(numEpisode) && numSeason >= 0 && numEpisode >= 0;
        const isEpisodeItem = (mediaType === 'episode' || mediaType === 'tvshow') && hasValidEp;
        const badgeText = isEpisodeItem
            ? `S${String(numSeason).padStart(2, '0')}E${String(numEpisode).padStart(2, '0')}`
            : (mediaType === 'movie' ? 'MOVIE' : (mediaType === 'episode' ? 'EPISODE' : (mediaType === 'tvshow' ? 'SERIES' : (attributes.media_type || cachedItem?.type || ''))));

        // Badge placement style
        const badgeStyle = this._config.badge_style || this._config.media_type_badge_style || 'poster';
        const showBadge = this._config.show_media_type_badge !== false && !!badgeText;
        const isInlineBadge = badgeStyle === 'inline';
        const showInlineBadge = showBadge && isInlineBadge && !!badgeText;

        let showPosterBadge = false;
        let showHeaderBadge = false;

        if (showBadge && badgeStyle !== 'none') {
            if (badgeStyle === 'poster') {
                showPosterBadge = true;
            } else if (badgeStyle === 'header') {
                showHeaderBadge = true;
            }
        }

        // Runtime
        const rawMinutes = attributes.runtime_minutes || (durationSeconds > 0 ? Math.round(durationSeconds / 60) : (cachedItem?.runtime_minutes || 0));
        const runtimeFormatted = (mediaType === 'audio' && durationSeconds > 0)
            ? `${Math.floor(durationSeconds / 60)}m ${Math.floor(durationSeconds % 60)}s`
            : (rawMinutes > 0 ? formatRuntime(rawMinutes) : '');
        const runtimeStr = (this._config.show_runtime !== false && runtimeFormatted) ? runtimeFormatted : '';

        // Rating
        const rawRating = attributes.community_rating ?? cachedItem?.community_rating ?? cachedItem?.rating;
        const numRating = Number(rawRating);
        const communityRating = (!isNaN(numRating) && numRating > 0) ? numRating.toFixed(1) : (rawRating ? String(rawRating) : '');
        const ratingStr = (this._config.show_ratings !== false && communityRating) ? communityRating : '';

        const effectiveGenres = (attributes.genres && attributes.genres.length > 0) ? attributes.genres : (cachedItem?.genres || []);
        const genres = (this._config.show_genres !== false && effectiveGenres?.length) ? effectiveGenres.slice(0, 3) : [];
        const hasMetaLine = isInlineBadge
            ? !!(showInlineBadge || yearStr || runtimeStr || ratingStr || genres.length > 0)
            : !!(yearStr || genres.length > 0);

        const effectiveUser = attributes.user_name || (this.hass as any)?.user?.name || '';
        const effectiveClient = attributes.client || (stateObj.attributes as any).app_name || (stateObj.attributes as any).friendly_name || '';
        const effectiveDevice = attributes.device_name || '';
        const sessionItems = resolveNowPlayingSessionItems(this._config);
        const userName = sessionItems.includes('user') ? effectiveUser : '';
        const clientInfo = sessionItems.includes('client') ? effectiveClient : '';
        const deviceInfo = sessionItems.includes('device') ? effectiveDevice : '';
        const sourceInfo = [...new Set([deviceInfo, clientInfo].filter(Boolean))].join(' · ');

        // Determine effective favorite status using optimistic override if available
        const isFavorite = currentItemId && this._optimisticFavorites[currentItemId] !== undefined
            ? this._optimisticFavorites[currentItemId]
            : (attributes.is_favorite || cachedItem?.is_favorite || false);

        // SVG ring circumference for stop animation (r=20 => C=2*PI*20 ≈ 125.66)
        const ringCircumference = 125.66;
        const ringOffset = ringCircumference * (1 - this._longPressProgress);

        const supportsRemote = this._supportsRemote(stateObj);

        if (this._config.playing_display_mode === 'full_art') {
            return this._renderFullArtPlayingMode({
                stateObj,
                rawStateObj,
                attributes,
                cachedItem,
                imageUrl,
                backdropUrl,
                displayTitle,
                subtitle,
                mediaType,
                badgeText,
                showBadge,
                badgeStyle,
                showInlineBadge,
                showHeaderBadge,
                yearStr,
                runtimeStr,
                ratingStr,
                genres,
                userName,
                sourceInfo,
                isFavorite,
                supportsRemote,
                isPaused,
                isMusic,
                durationSeconds,
                displayPositionSeconds,
                curProgress,
                handleLeft,
                ringCircumference,
                ringOffset,
            });
        }

        return html`
            <ha-card class="jellyha-now-playing ${showBackground ? 'has-background' : ''} ${this._config.title ? 'has-title' : ''}" style="--card-dominant-color: ${this._dominantColor};">
                ${showBackground ? html`
                    <div class="card-background" style="background-image: url('${backdropUrl}')"></div>
                    <div class="card-overlay"></div>
                ` : nothing}
                
                <div class="card-content">
                    ${this._config.title ? html`
                        <div class="card-header">${this._config.title}</div>
                    ` : nothing}
                    
                    <div class="main-container">
                        ${imageUrl ? html`
                            <div class="poster-container ${supportsRemote ? '' : 'no-rewind'}" @click=${supportsRemote ? this._handlePosterRewind : undefined}>
                                <img src="${addImageParams(imageUrl, 160)}" alt="${displayTitle}" loading="eager" fetchpriority="high" />
                                
                                ${showPosterBadge ? html`
                                    <span class="poster-badge media-type-badge ${mediaType}">${badgeText}</span>
                                ` : nothing}
                                ${!isInlineBadge && ratingStr ? html`
                                    <span class="poster-badge rating-badge rating-pill">
                                        <ha-icon icon="mdi:star"></ha-icon>
                                        <span>${ratingStr}</span>
                                    </span>
                                ` : nothing}
                                ${!isInlineBadge && runtimeStr ? html`
                                    <span class="poster-badge runtime-badge genre-pill">
                                        <span>${runtimeStr}</span>
                                    </span>
                                ` : nothing}

                                ${this._rewindActive ? html`
                                    <div class="rewind-overlay">
                                        <span>${localize(this.hass.locale?.language || this.hass.language, 'rewinding')}</span>
                                    </div>
                                ` : nothing}
                            </div>
                        ` : nothing}
                        
                        <div class="info-container">
                            <div class="title-row">
                                ${this._config.show_title !== false ? html`<div class="title">${displayTitle}</div>` : nothing}
                                <div class="header-actions">
                                    ${showHeaderBadge ? html`
                                        <span class="media-type-badge header-badge ${mediaType}">${badgeText}</span>
                                    ` : nothing}
                                    ${this._renderAudioTrackSelector(stateObj)}
                                    ${this._renderTransferButton(stateObj)}
                                    ${this._renderPowerButton()}
                                </div>
                            </div>

                            <div class="info-top info-middle">
                                ${this._overflowState < 4 && subtitle ? html`<div class="subtitle">${subtitle}</div>` : nothing}
                                ${this._overflowState < 3 ? this._renderMetaRow({
                                    badge: showInlineBadge ? html`<span class="media-type-badge inline-badge ${mediaType}">${badgeText}</span>` : nothing,
                                    year: yearStr,
                                    runtime: isInlineBadge ? runtimeStr : undefined,
                                    rating: isInlineBadge ? ratingStr : undefined,
                                    genres: this._overflowState < 2 ? genres : [],
                                    isInline: isInlineBadge,
                                }) : nothing}
                                ${this._overflowState < 1 ? this._renderSessionLine(effectiveUser, effectiveDevice, effectiveClient) : nothing}
                            </div>

                            <div class="info-bottom">
                                ${supportsRemote && this._config.show_controls !== false ? html`
                                    <div class="playback-controls">
                                        ${isMusic ? html`
                                            <ha-icon-button class="music-subtle-btn ${isFavorite ? 'active' : ''}" .label=${'Favorite'} @click=${() => this._handleFavoriteToggle(attributes.item_id!, isFavorite)}>
                                                <ha-icon icon="${isFavorite ? 'mdi:heart' : 'mdi:heart-outline'}"></ha-icon>
                                            </ha-icon-button>
                                            <ha-icon-button .label=${localize(this.hass.locale?.language || this.hass.language, 'previous') || 'Previous'} @click=${() => this._handleControl('PreviousTrack')}>
                                                <ha-icon icon="mdi:skip-previous"></ha-icon>
                                            </ha-icon-button>
                                        ` : html`
                                            <ha-icon-button class="seek-btn" .label=${'Rewind 10s'} @click=${() => this._handleSeekRelative(-10)}>
                                                <ha-icon icon="mdi:rewind-10"></ha-icon>
                                            </ha-icon-button>
                                        `}

                                        <div class="play-pause-wrapper ${this._stopPulse ? 'stop-pulse' : ''}"
                                            @pointerdown=${this._startLongPress}
                                            @pointerup=${this._endLongPress}
                                            @pointerleave=${this._endLongPress}
                                            @contextmenu=${(e: Event) => e.preventDefault()}
                                        >
                                            ${(this._rewindActive || this._isSeeking || rawStateObj.state === 'buffering') ? html`
                                                <ha-icon-button class="play-pause-btn spinning" .label=${localize(this.hass.locale?.language || this.hass.language, 'loading')}>
                                                    <ha-icon icon="mdi:loading"></ha-icon>
                                                </ha-icon-button>
                                            ` : isPaused ? html`
                                                <ha-icon-button class="play-pause-btn" .label=${localize(this.hass.locale?.language || this.hass.language, 'play')} @click=${() => { if (this._longPressConsumed) { this._longPressConsumed = false; return; } this._handleControl(isMusic ? 'PlayPause' : 'Unpause'); }}>
                                                    <ha-icon icon="mdi:play"></ha-icon>
                                                </ha-icon-button>
                                            ` : html`
                                                <ha-icon-button class="play-pause-btn" .label=${localize(this.hass.locale?.language || this.hass.language, 'pause')} @click=${() => { if (this._longPressConsumed) { this._longPressConsumed = false; return; } this._handleControl('Pause'); }}>
                                                    <ha-icon icon="mdi:pause"></ha-icon>
                                                </ha-icon-button>
                                            `}
                                            ${this._longPressProgress > 0 ? html`
                                                <svg class="stop-ring" viewBox="0 0 44 44">
                                                    <circle cx="22" cy="22" r="20"
                                                        stroke="#ef4444" stroke-width="3" fill="none"
                                                        stroke-dasharray="${ringCircumference}"
                                                        stroke-dashoffset="${ringOffset}"
                                                        stroke-linecap="round"
                                                        transform="rotate(-90 22 22)" />
                                                </svg>
                                            ` : nothing}
                                        </div>

                                        ${isMusic ? html`
                                            <ha-icon-button .label=${localize(this.hass.locale?.language || this.hass.language, 'next') || 'Next'} @click=${() => this._handleControl('NextTrack')}>
                                                <ha-icon icon="mdi:skip-next"></ha-icon>
                                            </ha-icon-button>
                                            <ha-icon-button class="music-subtle-btn ${(attributes.repeat_mode && attributes.repeat_mode !== 'RepeatNone') ? 'active' : ''}" .label=${'Repeat'} @click=${() => this._handleRepeatMode(attributes.session_id!, attributes.repeat_mode || 'RepeatNone')}>
                                                <ha-icon icon="${attributes.repeat_mode === 'RepeatOne' ? 'mdi:repeat-once' : 'mdi:repeat'}"></ha-icon>
                                            </ha-icon-button>
                                        ` : html`
                                            <ha-icon-button class="seek-btn" .label=${'Forward 30s'} @click=${() => this._handleSeekRelative(30)}>
                                                <ha-icon icon="mdi:fast-forward-30"></ha-icon>
                                            </ha-icon-button>
                                        `}
                                        ${this._renderSkipSegmentPill(stateObj, cachedItem, currentPositionSeconds, supportsRemote)}
                                    </div>
                                ` : html`
                                    ${this._renderSkipSegmentPill(stateObj, cachedItem, currentPositionSeconds, supportsRemote, true)}
                                `}

                                ${this._renderVolumeControls()}

                                <div class="progress-container ${supportsRemote ? '' : 'readonly'}"
                                    @pointerdown=${supportsRemote ? this._startDrag : undefined}
                                    @pointermove=${supportsRemote ? this._handleDrag : undefined}
                                    @pointerup=${supportsRemote ? this._endDrag : undefined}
                                    @pointercancel=${supportsRemote ? this._cancelDrag : undefined}
                                >
                                    <div class="progress-bar">
                                        <div class="progress-fill" style="width: ${curProgress}%; transition: ${this._isDragging || this._optimisticSeekPercent !== null || this._isSeeking ? 'none' : 'width 1s linear'}; background: ${this._dominantColor}"></div>
                                        <div class="seek-handle" style="left: ${handleLeft}; transition: ${this._isDragging || this._optimisticSeekPercent !== null || this._isSeeking ? 'none' : 'left 1s linear'}; transform: translate(-50%, -50%) ${this._isDragging ? 'scale(1.3)' : 'scale(1)'}; background: ${this._dominantColor}"></div>
                                    </div>
                                </div>

                                ${this._config.show_time && durationSeconds > 0 ? html`
                                    <div class="timestamps">
                                        <span class="time-elapsed">${this._formatSeconds(displayPositionSeconds)}</span>
                                        <span class="time-remaining">${this._formatSeconds(-(durationSeconds - displayPositionSeconds))}</span>
                                    </div>
                                ` : nothing}
                            </div>
                        </div>
                    </div>
                </div>
                ${this._renderTransferPopover(stateObj)}
            </ha-card>
        `;
    }

    private _renderFullArtPlayingMode(p: {
        stateObj: HassEntity;
        rawStateObj: HassEntity;
        attributes: NowPlayingSensorData;
        cachedItem?: any;
        imageUrl?: string;
        backdropUrl?: string;
        displayTitle: string;
        subtitle: string;
        mediaType: string;
        badgeText: string;
        showBadge: boolean;
        badgeStyle: string;
        showInlineBadge: boolean;
        showHeaderBadge: boolean;
        yearStr: string;
        runtimeStr: string;
        ratingStr: string;
        genres: string[];
        userName: string;
        sourceInfo: string;
        isFavorite: boolean;
        supportsRemote: boolean;
        isPaused: boolean;
        isMusic: boolean;
        durationSeconds: number;
        displayPositionSeconds: number;
        curProgress: number;
        handleLeft: string;
        ringCircumference: number;
        ringOffset: number;
    }): TemplateResult {
        const isPosterSource = this._config.playing_artwork_source === 'poster';
        const isContainFit = this._config.playing_artwork_fit === 'contain';
        const fitClass = isContainFit ? 'fit-contain' : 'fit-cover';
        let heroUrl: string | undefined;
        let sourceClass = 'backdrop-source';

        if (isPosterSource) {
            heroUrl = p.imageUrl || p.backdropUrl;
            sourceClass = 'poster-source';
        } else {
            heroUrl = p.backdropUrl || p.imageUrl;
            sourceClass = 'backdrop-source';
        }

        const heroImgSrc = heroUrl ? addImageParams(heroUrl, isPosterSource ? 640 : 960) : '';

        return html`
            <ha-card class="jellyha-now-playing has-background full-art-playing-card ${fitClass} ${this._config.title ? 'has-title' : ''}" style="--card-dominant-color: ${this._dominantColor};">
                <div class="full-art-backdrop-container">
                    ${heroImgSrc ? html`
                        <img class="full-art-hero-img ${sourceClass} ${fitClass}" src="${heroImgSrc}" alt="${p.displayTitle}" />
                    ` : nothing}
                    <div class="full-art-scrim"></div>
                </div>

                <div class="full-art-top-overlay">
                    ${this._config.title ? html`
                        <div class="card-header">${this._config.title}</div>
                    ` : nothing}

                    <div class="full-art-header-row">
                        <div class="title-row">
                            ${this._config.show_title !== false ? html`<div class="title">${p.displayTitle}</div>` : html`<div></div>`}
                            ${(p.showBadge && p.badgeStyle === 'poster') ? html`
                                <span class="media-type-badge header-badge ${p.mediaType}">${p.badgeText}</span>
                            ` : nothing}
                        </div>
                        <div class="header-actions">
                            ${p.showHeaderBadge ? html`
                                <span class="media-type-badge header-badge ${p.mediaType}">${p.badgeText}</span>
                            ` : nothing}
                            ${this._renderAudioTrackSelector(p.stateObj)}
                            ${this._renderTransferButton(p.stateObj)}
                            ${this._renderPowerButton()}
                        </div>
                    </div>

                    ${p.subtitle ? html`<div class="subtitle">${p.subtitle}</div>` : nothing}

                    ${this._renderMetaRow({
                        badge: p.showInlineBadge ? html`<span class="media-type-badge inline-badge ${p.mediaType}">${p.badgeText}</span>` : nothing,
                        year: p.yearStr,
                        runtime: p.runtimeStr,
                        rating: p.ratingStr,
                        genres: p.genres,
                        isInline: true,
                    })}

                    ${this._renderSessionLine(
                        p.attributes.user_name || (this.hass as any)?.user?.name || '',
                        p.attributes.device_name || '',
                        p.attributes.client || (p.stateObj.attributes as any).app_name || (p.stateObj.attributes as any).friendly_name || ''
                    )}

                    ${this._config.show_description !== false && (p.attributes.overview || p.cachedItem?.description) ? html`
                        <div class="full-art-overview">${p.attributes.overview || p.cachedItem?.description}</div>
                    ` : nothing}
                </div>

                <div class="full-art-bottom-overlay">

                    ${p.supportsRemote && this._config.show_controls !== false ? html`
                        <div class="playback-controls">
                            ${p.isMusic ? html`
                                <ha-icon-button class="music-subtle-btn ${p.isFavorite ? 'active' : ''}" .label=${'Favorite'} @click=${() => this._handleFavoriteToggle(p.attributes.item_id!, p.isFavorite)}>
                                    <ha-icon icon="${p.isFavorite ? 'mdi:heart' : 'mdi:heart-outline'}"></ha-icon>
                                </ha-icon-button>
                                <ha-icon-button .label=${localize(this.hass.locale?.language || this.hass.language, 'previous') || 'Previous'} @click=${() => this._handleControl('PreviousTrack')}>
                                    <ha-icon icon="mdi:skip-previous"></ha-icon>
                                </ha-icon-button>
                            ` : html`
                                <ha-icon-button class="seek-btn" .label=${'Rewind 10s'} @click=${() => this._handleSeekRelative(-10)}>
                                    <ha-icon icon="mdi:rewind-10"></ha-icon>
                                </ha-icon-button>
                            `}

                            <div class="play-pause-wrapper ${this._stopPulse ? 'stop-pulse' : ''}"
                                @pointerdown=${this._startLongPress}
                                @pointerup=${this._endLongPress}
                                @pointerleave=${this._endLongPress}
                                @contextmenu=${(e: Event) => e.preventDefault()}
                            >
                                ${(this._rewindActive || this._isSeeking || p.rawStateObj.state === 'buffering') ? html`
                                    <ha-icon-button class="play-pause-btn spinning" .label=${localize(this.hass.locale?.language || this.hass.language, 'loading')}>
                                        <ha-icon icon="mdi:loading"></ha-icon>
                                    </ha-icon-button>
                                ` : p.isPaused ? html`
                                    <ha-icon-button class="play-pause-btn" .label=${localize(this.hass.locale?.language || this.hass.language, 'play')} @click=${() => { if (this._longPressConsumed) { this._longPressConsumed = false; return; } this._handleControl(p.isMusic ? 'PlayPause' : 'Unpause'); }}>
                                        <ha-icon icon="mdi:play"></ha-icon>
                                    </ha-icon-button>
                                ` : html`
                                    <ha-icon-button class="play-pause-btn" .label=${localize(this.hass.locale?.language || this.hass.language, 'pause')} @click=${() => { if (this._longPressConsumed) { this._longPressConsumed = false; return; } this._handleControl('Pause'); }}>
                                        <ha-icon icon="mdi:pause"></ha-icon>
                                    </ha-icon-button>
                                `}
                                ${this._longPressProgress > 0 ? html`
                                    <svg class="stop-ring" viewBox="0 0 44 44">
                                        <circle cx="22" cy="22" r="20"
                                            stroke="#ef4444" stroke-width="3" fill="none"
                                            stroke-dasharray="${p.ringCircumference}"
                                            stroke-dashoffset="${p.ringOffset}"
                                            stroke-linecap="round"
                                            transform="rotate(-90 22 22)" />
                                    </svg>
                                ` : nothing}
                            </div>

                            ${p.isMusic ? html`
                                <ha-icon-button .label=${localize(this.hass.locale?.language || this.hass.language, 'next') || 'Next'} @click=${() => this._handleControl('NextTrack')}>
                                    <ha-icon icon="mdi:skip-next"></ha-icon>
                                </ha-icon-button>
                                <ha-icon-button class="music-subtle-btn ${(p.attributes.repeat_mode && p.attributes.repeat_mode !== 'RepeatNone') ? 'active' : ''}" .label=${'Repeat'} @click=${() => this._handleRepeatMode(p.attributes.session_id!, p.attributes.repeat_mode || 'RepeatNone')}>
                                    <ha-icon icon="${p.attributes.repeat_mode === 'RepeatOne' ? 'mdi:repeat-once' : 'mdi:repeat'}"></ha-icon>
                                </ha-icon-button>
                            ` : html`
                                <ha-icon-button class="seek-btn" .label=${'Forward 30s'} @click=${() => this._handleSeekRelative(30)}>
                                    <ha-icon icon="mdi:fast-forward-30"></ha-icon>
                                </ha-icon-button>
                            `}
                            ${this._renderSkipSegmentPill(p.stateObj, p.cachedItem, p.displayPositionSeconds, p.supportsRemote)}
                        </div>
                    ` : html`
                        ${this._renderSkipSegmentPill(p.stateObj, p.cachedItem, p.displayPositionSeconds, p.supportsRemote, true)}
                    `}

                    ${this._renderVolumeControls()}

                    <div class="progress-container ${p.supportsRemote ? '' : 'readonly'}"
                        @pointerdown=${p.supportsRemote ? this._startDrag : undefined}
                        @pointermove=${p.supportsRemote ? this._handleDrag : undefined}
                        @pointerup=${p.supportsRemote ? this._endDrag : undefined}
                        @pointercancel=${p.supportsRemote ? this._cancelDrag : undefined}
                    >
                        <div class="progress-bar">
                            <div class="progress-fill" style="width: ${p.curProgress}%; transition: ${this._isDragging || this._optimisticSeekPercent !== null || this._isSeeking ? 'none' : 'width 1s linear'}; background: ${this._dominantColor}"></div>
                            <div class="seek-handle" style="left: ${p.handleLeft}; transition: ${this._isDragging || this._optimisticSeekPercent !== null || this._isSeeking ? 'none' : 'left 1s linear'}; transform: translate(-50%, -50%) ${this._isDragging ? 'scale(1.3)' : 'scale(1)'}; background: ${this._dominantColor}"></div>
                        </div>
                    </div>

                    ${this._config.show_time && p.durationSeconds > 0 ? html`
                        <div class="timestamps">
                            <span class="time-elapsed">${this._formatSeconds(p.displayPositionSeconds)}</span>
                            <span class="time-remaining">${this._formatSeconds(-(p.durationSeconds - p.displayPositionSeconds))}</span>
                        </div>
                    ` : nothing}
                </div>
                ${this._renderTransferPopover(p.stateObj)}
            </ha-card>
        `;
    }

    private _phrases: string[] = [];

    private async _fetchPhrases(): Promise<void> {
        if (this._phrases.length > 0) return;
        try {
            const response = await fetch('/jellyha_static/phrases.json');
            if (response.ok) {
                this._phrases = await response.json();
            }
        } catch (e) {
            console.warn('JellyHA: Could not fetch phrases.json', e);
        }
    }

    private _renderEmpty(): TemplateResult {
        this._fetchPhrases(); // Trigger async fetch

        const isDarkMode = this.hass.themes?.darkMode;
        const logoUrl = isDarkMode
            ? 'https://raw.githubusercontent.com/home-assistant/brands/master/custom_integrations/jellyha/dark_logo.png'
            : 'https://raw.githubusercontent.com/home-assistant/brands/master/custom_integrations/jellyha/logo.png';
        const iconUrl = 'https://raw.githubusercontent.com/home-assistant/brands/master/custom_integrations/jellyha/icon.png';

        let phrase = localize(this.hass.locale?.language || this.hass.language, 'nothing_playing');

        if (this._phrases.length > 0) {
            const daySeed = Math.floor(Date.now() / (1000 * 60 * 60 * 24));
            const phraseIndex = daySeed % this._phrases.length;
            phrase = this._phrases[phraseIndex];

            // Get unwatched number - scope to the same instance as this card's entity
            const configEntity = this._config?.entity || '';
            const entityBase = resolveInstanceSensorBase(configEntity);
            const scopedSensor = entityBase ? `${entityBase}_unwatched` : '';
            // Try scoped sensor first, fall back to global search for single-instance setups
            let unwatchedSensor = scopedSensor && this.hass.states[scopedSensor] ? scopedSensor : '';
            if (!unwatchedSensor) {
                unwatchedSensor = Object.keys(this.hass.states).find(e => e.startsWith('sensor.') && e.endsWith('_unwatched')) || '';
            }
            const count = unwatchedSensor ? this.hass.states[unwatchedSensor].state : "0";

            phrase = phrase.replace(/\[number\]/g, count);
        }

        return html`
            <ha-card class="jellyha-now-playing empty-state">
                <div class="empty-top-actions">
                    ${this._renderRouletteButton()}
                    ${this._renderPowerButton()}
                </div>
                <div class="card-content">
                    <div class="logo-container full-logo">
                        <img src="${logoUrl}" alt="JellyHA Logo" />
                    </div>
                    <div class="logo-container mini-icon">
                        <img src="${iconUrl}" alt="JellyHA Icon" />
                    </div>
                    <p>${phrase}</p>
                </div>
            </ha-card>
        `;
    }

    private _renderIdleShowcase(): TemplateResult {
        if (this._idleItems.length === 0) {
            if (!this._fetchingIdleItems) {
                this._fetchIdleLibraryItems();
            }
            return this._renderEmpty();
        }

        const currentItem = this._idleItems[this._currentIdleIndex];
        if (!currentItem) {
            return this._renderEmpty();
        }

        if (!this._idleTimer) {
            this._startIdleTimer();
        }

        const prevItem = this._prevIdleIndex !== null ? this._idleItems[this._prevIdleIndex] : null;
        const lang = this.hass.locale?.language || this.hass.language;

        if (this._config.idle_display_mode === 'card') {
            return this._renderIdleCardMode(currentItem, prevItem, lang);
        }

        return this._renderIdleBackdropMode(currentItem, prevItem, lang);
    }

    private _getItemFromLatestSensor(type: 'movie' | 'episode'): MediaItem | null {
        if (!this.hass?.states) return null;

        const configEntity = this._config?.entity || '';
        let prefix = 'jellyha';
        if (configEntity.startsWith('media_player.')) {
            const raw = configEntity.replace(/^media_player\./, '');
            prefix = raw.includes('_') ? raw.substring(0, raw.lastIndexOf('_')) : raw;
        }

        const sensorEntityId = type === 'movie'
            ? `sensor.${prefix}_latest_movie`
            : `sensor.${prefix}_latest_episode`;

        const stateObj = this.hass.states[sensorEntityId] || this.hass.states[`sensor.jellyha_latest_${type}`];
        if (!stateObj || !stateObj.attributes || stateObj.state === 'unavailable' || stateObj.state === 'unknown') {
            return null;
        }

        const attrs = stateObj.attributes;
        return {
            id: attrs.item_id || stateObj.state,
            name: attrs.title || attrs.name || stateObj.state,
            type: type === 'movie' ? 'Movie' : 'Episode',
            year: attrs.year,
            description: attrs.overview || attrs.description,
            genres: attrs.genres || [],
            rating: attrs.rating,
            community_rating: attrs.community_rating,
            official_rating: attrs.official_rating,
            critic_rating: attrs.critic_rating,
            runtime_minutes: attrs.runtime_minutes,
            poster_url: attrs.poster_url,
            series_poster_url: attrs.series_poster_url as string | undefined,
            backdrop_url: attrs.backdrop_url,
            series_name: attrs.series_name,
            season: attrs.season,
            episode: attrs.episode,
            date_added: attrs.date_added,
            dynamic_range: attrs.dynamic_range,
            resolution: attrs.resolution,
            jellyfin_url: (attrs.jellyfin_url as string) || '',
        } as unknown as MediaItem;
    }

    private _renderIdleBackdropMode(currentItem: MediaItem, prevItem: MediaItem | null, lang: string): TemplateResult {
        const currentBackdrop = addImageParams(currentItem.backdrop_url || currentItem.poster_url, 960);
        const prevBackdrop = prevItem ? addImageParams(prevItem.backdrop_url || prevItem.poster_url, 960) : '';

        const rawRating = currentItem.community_rating ?? currentItem.rating;
        const communityRating = (typeof rawRating === 'number' && !isNaN(rawRating) && rawRating > 0) ? rawRating.toFixed(1) : (rawRating ? String(rawRating) : '');
        const runtime = currentItem.runtime_minutes ? formatRuntime(currentItem.runtime_minutes) : '';
        const rawGenres = currentItem.genres && currentItem.genres.length > 0 ? currentItem.genres.slice(0, 3) : [];
        const genres = this._config.show_genres !== false ? rawGenres : [];

        // Media Type Badge & Option B Latest Spotlight Badge
        const showBadge = this._config.show_media_type_badge !== false && this._config.badge_style !== 'none';
        const badgeStyle = this._config.badge_style || this._config.media_type_badge_style || 'poster';
        const isInlineBadge = showBadge && badgeStyle === 'inline';
        const isTopBadge = showBadge && !isInlineBadge;

        const isMovie = currentItem.type === 'Movie';
        const isEpisode = currentItem.type === 'Episode';
        const isSeries = currentItem.type === 'Series' || (!isMovie && !isEpisode);
        const rawSeason = currentItem.season;
        const rawEpisode = currentItem.episode;
        const numSeason = Number(rawSeason);
        const numEpisode = Number(rawEpisode);
        const hasValidEp = rawSeason != null && rawEpisode != null && !isNaN(numSeason) && !isNaN(numEpisode) && numSeason >= 0 && numEpisode >= 0;
        const isEpisodeItem = isEpisode && hasValidEp;
        const epPrefix = isEpisodeItem
            ? `S${String(numSeason).padStart(2, '0')}E${String(numEpisode).padStart(2, '0')}`
            : '';

        let displayTitle = '';
        let subtitle = '';

        if (isEpisode) {
            displayTitle = currentItem.name || currentItem.series_name || '';
            const showSubtitle = this._config.show_subtitle !== false;
            subtitle = showSubtitle ? (currentItem.series_name || currentItem.tagline || '') : '';
        } else {
            displayTitle = currentItem.name || '';
            const showSubtitle = this._config.show_subtitle !== false;
            subtitle = showSubtitle ? (currentItem.tagline || '') : '';
        }

        const isFirstOfItsType = this._idleItems.findIndex(it => {
            if (isMovie) return it.type === 'Movie';
            if (isEpisode) return it.type === 'Episode';
            return it.type === 'Series' || (it.type !== 'Movie' && it.type !== 'Episode');
        }) === this._currentIdleIndex;

        const isLatest = this._config.idle_content_source === 'latest_movie' ||
                         this._config.idle_content_source === 'latest_episode' ||
                         this._config.idle_content_source === 'latest_both' ||
                         (this._config.idle_content_source === 'recent' && isFirstOfItsType);

        const isEpisodeWithPrefix = isEpisode && !!epPrefix;
        const episodeBadgeText = (isLatest && isEpisodeWithPrefix) ? epPrefix : null;
        const badgeTypeClass = isMovie ? 'movie' : (isEpisode ? 'episode' : 'series');
        const badgeText = isLatest
            ? (isMovie ? localize(lang, 'card.latest_movie_badge') || 'LATEST MOVIE' : (isEpisode ? localize(lang, 'card.latest_episode_badge') || 'LATEST EPISODE' : localize(lang, 'card.latest_series_badge') || 'LATEST SERIES'))
            : (isMovie ? localize(lang, 'movie') || 'Movie' : (isEpisodeWithPrefix ? epPrefix : (localize(lang, 'episode') || 'Episode')));

        return html`
            <ha-card class="jellyha-now-playing has-background idle-showcase-card">
                <div class="idle-backdrop-container">
                    <img class="idle-backdrop-img" src="${currentBackdrop}" alt="${currentItem.name}" />
                    ${prevBackdrop ? html`
                        <img class="idle-backdrop-img prev-backdrop ${this._idleFadeOut ? 'fade-out' : ''}" src="${prevBackdrop}" alt="" />
                    ` : nothing}
                    <div class="idle-backdrop-scrim"></div>
                </div>

                <div class="idle-backdrop-top-actions">
                    ${isTopBadge ? html`
                        <span class="media-type-badge idle-backdrop-top-badge ${isLatest ? 'latest-badge' : ''} ${badgeTypeClass}">${badgeText}</span>
                        ${episodeBadgeText ? html`
                            <span class="media-type-badge idle-backdrop-top-badge ${badgeTypeClass}">${episodeBadgeText}</span>
                        ` : nothing}
                    ` : nothing}
                    ${this._renderRouletteButton()}
                    ${this._renderPowerButton()}
                </div>

                <div class="idle-bottom-content">
                    <div class="title-row">
                        ${this._config.show_title !== false ? html`
                            <h2 class="idle-title">${displayTitle}</h2>
                        ` : nothing}
                    </div>
                    ${subtitle ? html`
                        <div class="subtitle-row">
                            <span class="subtitle">${subtitle}</span>
                        </div>
                    ` : nothing}
                    ${this._renderMetaRow({
                        badge: isInlineBadge ? html`
                            <span class="media-type-badge inline-badge ${isLatest ? 'latest-badge' : ''} ${badgeTypeClass}">${badgeText}</span>
                            ${episodeBadgeText ? html`
                                <span class="media-type-badge inline-badge ${badgeTypeClass}">${episodeBadgeText}</span>
                            ` : nothing}
                        ` : nothing,
                        year: this._config.show_year !== false && currentItem.year ? currentItem.year : undefined,
                        runtime: this._config.show_runtime !== false && runtime ? runtime : undefined,
                        rating: this._config.show_ratings !== false && communityRating ? communityRating : undefined,
                        genres,
                        isInline: true,
                    })}
                    ${this._config.show_description !== false && currentItem.description ? html`
                        <p class="idle-overview">${currentItem.description}</p>
                    ` : nothing}
                </div>
            </ha-card>
        `;
    }

    private _renderIdleCardMode(item: MediaItem, prevItem: MediaItem | null, lang: string): TemplateResult {
        const backdropUrl = addImageParams(item.backdrop_url || item.poster_url, 960);
        const prevBackdrop = prevItem ? addImageParams(prevItem.backdrop_url || prevItem.poster_url, 960) : '';

        const posterSrc = (this._config.use_series_image && item.series_poster_url) ? item.series_poster_url : (item.poster_url || item.backdrop_url);
        const posterUrl = addImageParams(posterSrc, 320);

        const prevPosterSrc = (prevItem && this._config.use_series_image && prevItem.series_poster_url) ? prevItem.series_poster_url : (prevItem?.poster_url || prevItem?.backdrop_url);
        const prevPoster = prevPosterSrc ? addImageParams(prevPosterSrc, 320) : '';

        const rawRating = item.community_rating ?? item.rating;
        const communityRating = (typeof rawRating === 'number' && !isNaN(rawRating) && rawRating > 0) ? rawRating.toFixed(1) : (rawRating ? String(rawRating) : '');
        const runtime = item.runtime_minutes ? formatRuntime(item.runtime_minutes) : '';
        const runtimeStr = (this._config.show_runtime !== false && runtime) ? runtime : '';
        const ratingStr = (this._config.show_ratings !== false && communityRating) ? communityRating : '';
        const rawGenres = item.genres && item.genres.length > 0 ? item.genres.slice(0, 3) : [];
        const genres = this._config.show_genres !== false ? rawGenres : [];

        // Badge placement style
        const badgeStyle = this._config.badge_style || this._config.media_type_badge_style || 'poster';
        const showBadge = this._config.show_media_type_badge !== false && badgeStyle !== 'none';
        const isInlineBadge = showBadge && badgeStyle === 'inline';

        const isMovie = item.type === 'Movie';
        const isEpisode = item.type === 'Episode';
        const isSeries = item.type === 'Series' || (!isMovie && !isEpisode);
        const rawSeason = item.season;
        const rawEpisode = item.episode;
        const numSeason = Number(rawSeason);
        const numEpisode = Number(rawEpisode);
        const hasValidEp = rawSeason != null && rawEpisode != null && !isNaN(numSeason) && !isNaN(numEpisode) && numSeason >= 0 && numEpisode >= 0;
        const isEpisodeItem = isEpisode && hasValidEp;
        const epPrefix = isEpisodeItem
            ? `S${String(numSeason).padStart(2, '0')}E${String(numEpisode).padStart(2, '0')}`
            : '';

        let displayTitle = '';
        let subtitle = '';

        if (isEpisode) {
            displayTitle = item.name || item.series_name || '';
            const showSubtitle = this._config.show_subtitle !== false;
            subtitle = showSubtitle ? (item.series_name || item.tagline || '') : '';
        } else {
            displayTitle = item.name || '';
            const showSubtitle = this._config.show_subtitle !== false;
            subtitle = showSubtitle ? (item.tagline || '') : '';
        }

        const isFirstOfItsType = this._idleItems.findIndex(it => {
            if (isMovie) return it.type === 'Movie';
            if (isEpisode) return it.type === 'Episode';
            return it.type === 'Series' || (it.type !== 'Movie' && it.type !== 'Episode');
        }) === this._currentIdleIndex;

        const isLatest = this._config.idle_content_source === 'latest_movie' ||
                         this._config.idle_content_source === 'latest_episode' ||
                         this._config.idle_content_source === 'latest_both' ||
                         (this._config.idle_content_source === 'recent' && isFirstOfItsType);

        const isEpisodeWithPrefix = isEpisode && !!epPrefix;
        const episodeBadgeText = (isLatest && isEpisodeWithPrefix) ? epPrefix : null;
        const badgeTypeClass = isMovie ? 'movie' : (isEpisode ? 'episode' : 'series');
        const badgeText = isLatest
            ? (isMovie ? localize(lang, 'card.latest_movie_badge') || 'LATEST MOVIE' : (isEpisode ? localize(lang, 'card.latest_episode_badge') || 'LATEST EPISODE' : localize(lang, 'card.latest_series_badge') || 'LATEST SERIES'))
            : (isMovie ? localize(lang, 'movie') || 'Movie' : (isEpisodeWithPrefix ? epPrefix : (localize(lang, 'episode') || 'Episode')));

        return html`
            <ha-card class="jellyha-now-playing has-background idle-card-mode">
                <div class="idle-card-bg-container">
                    ${backdropUrl ? html`
                        <img class="idle-card-bg-img" src="${backdropUrl}" alt="" />
                    ` : nothing}
                    ${prevBackdrop ? html`
                        <img class="idle-card-bg-img prev-bg ${this._idleFadeOut ? 'fade-out' : ''}" src="${prevBackdrop}" alt="" />
                    ` : nothing}
                    <div class="card-overlay"></div>
                </div>

                <div class="card-content">
                    <div class="main-container">
                        <div class="poster-container no-rewind">
                            <img class="idle-poster-img" src="${posterUrl}" alt="${item.name}" loading="eager" />
                            ${prevPoster ? html`
                                <img class="idle-poster-img prev-poster ${this._idleFadeOut ? 'fade-out' : ''}" src="${prevPoster}" alt="" />
                            ` : nothing}
                            ${showBadge && badgeStyle === 'poster' ? html`
                                <div class="poster-badge-group">
                                    <span class="poster-badge media-type-badge ${isLatest ? 'latest-badge' : ''} ${badgeTypeClass}">${badgeText}</span>
                                    ${episodeBadgeText ? html`
                                        <span class="poster-badge media-type-badge ${badgeTypeClass}">${episodeBadgeText}</span>
                                    ` : nothing}
                                </div>
                            ` : nothing}
                            ${!isInlineBadge && ratingStr ? html`
                                <span class="poster-badge rating-badge rating-pill">
                                    <ha-icon icon="mdi:star"></ha-icon>
                                    <span>${ratingStr}</span>
                                </span>
                            ` : nothing}
                            ${!isInlineBadge && runtimeStr ? html`
                                <span class="poster-badge runtime-badge genre-pill">
                                    <span>${runtimeStr}</span>
                                </span>
                            ` : nothing}
                        </div>

                        <div class="info-container">
                            <div class="info-top">
                                <div class="title-row">
                                    ${this._config.show_title !== false ? html`
                                        <span class="title" title="${item.series_name ? `${item.series_name} - ${item.name}` : displayTitle}">${displayTitle}</span>
                                    ` : nothing}
                                    <div class="header-actions">
                                        ${showBadge && badgeStyle === 'header' ? html`
                                            <span class="media-type-badge header-badge ${isLatest ? 'latest-badge' : ''} ${badgeTypeClass}">${badgeText}</span>
                                            ${episodeBadgeText ? html`
                                                <span class="media-type-badge header-badge ${badgeTypeClass}">${episodeBadgeText}</span>
                                            ` : nothing}
                                        ` : nothing}
                                        ${this._renderRouletteButton()}
                                        ${this._renderPowerButton()}
                                    </div>
                                </div>
                                ${subtitle ? html`
                                    <div class="subtitle-row">
                                        <span class="subtitle">${subtitle}</span>
                                    </div>
                                ` : nothing}
                                ${this._renderMetaRow({
                                    badge: (showBadge && isInlineBadge) ? html`
                                        <span class="media-type-badge inline-badge ${isLatest ? 'latest-badge' : ''} ${badgeTypeClass}">${badgeText}</span>
                                        ${episodeBadgeText ? html`
                                            <span class="media-type-badge inline-badge ${badgeTypeClass}">${episodeBadgeText}</span>
                                        ` : nothing}
                                    ` : nothing,
                                    year: this._config.show_year !== false && item.year ? item.year : undefined,
                                    runtime: isInlineBadge ? runtimeStr : undefined,
                                    rating: isInlineBadge ? ratingStr : undefined,
                                    genres,
                                    isInline: isInlineBadge,
                                })}
                                ${this._config.show_description !== false && item.description ? html`
                                    <div class="idle-card-desc">${item.description}</div>
                                ` : nothing}
                            </div>
                        </div>
                    </div>
                </div>
            </ha-card>
        `;
    }

    private _renderSessionLine(
        effectiveUser: string,
        effectiveDevice: string,
        effectiveClient: string
    ): TemplateResult | typeof nothing {
        const order = resolveNowPlayingSessionItems(this._config);
        const tokens: Array<{ key: string; val: string; bold: boolean }> = [];
        const seen = new Set<string>();
        for (const field of order) {
            let val = '';
            let bold = false;
            if (field === 'user') {
                val = effectiveUser;
                bold = true;
            } else if (field === 'device') {
                val = effectiveDevice;
            } else if (field === 'client') {
                val = effectiveClient;
            }
            if (!val) continue;
            if (field !== 'user' && seen.has(val)) continue;
            if (field !== 'user') seen.add(val);
            tokens.push({ key: field, val, bold });
        }
        if (tokens.length === 0) return nothing;
        const segments: Array<{ text: string; bold: boolean }> = [];
        for (const t of tokens) {
            const prev = segments[segments.length - 1];
            if (!t.bold && prev && !prev.bold) {
                prev.text += ` · ${t.val}`;
            } else {
                segments.push({ text: t.val, bold: t.bold });
            }
        }
        return html`<div class="client-line">${segments.map((seg, idx) => html`${idx > 0 ? ' · ' : ''}${seg.bold ? html`<strong>${seg.text}</strong>` : seg.text}`)}</div>`;
    }

    private _renderMetaRow(options: {
        badge?: TemplateResult | typeof nothing;
        year?: string | number | null;
        runtime?: string | null;
        rating?: string | number | null;
        genres?: string[];
        isInline?: boolean;
    }): TemplateResult | typeof nothing {
        const { badge, year, runtime, rating, genres = [], isInline = true } = options;
        const order = resolveNowPlayingMetadataItems(this._config);
        const yearStr = order.includes('year') && year ? String(year) : '';
        const runtimeStr = order.includes('runtime') && runtime ? String(runtime) : '';
        const ratingStr = order.includes('rating') && rating ? String(rating) : '';
        const activeGenres = order.includes('genres') && genres && genres.length > 0 ? genres : [];
        const hasBadge = Boolean(badge && badge !== nothing);

        type MetaEntry = { kind: 'badge' | 'text' | 'pill'; tpl: TemplateResult };
        const entries: MetaEntry[] = [];
        if (hasBadge) {
            entries.push({ kind: 'badge', tpl: html`${badge}` });
        }
        for (const field of order) {
            if (field === 'year' && yearStr) {
                entries.push({ kind: 'text', tpl: html`<span class="idle-meta-text meta-text meta-year">${yearStr}</span>` });
            } else if (field === 'runtime' && runtimeStr) {
                entries.push({ kind: 'text', tpl: html`<span class="idle-meta-text meta-text meta-runtime">${runtimeStr}</span>` });
            } else if (field === 'rating' && ratingStr) {
                entries.push({
                    kind: 'pill',
                    tpl: html`<span class="idle-rating-pill rating-pill"><ha-icon icon="mdi:star"></ha-icon><span>${ratingStr}</span></span>`,
                });
            } else if (field === 'genres' && activeGenres.length > 0) {
                entries.push({
                    kind: 'pill',
                    tpl: html`${activeGenres.map(g => html`<span class="genre-pill idle-genre-pill">${g}</span>`)}`,
                });
            }
        }

        if (entries.length === 0) {
            return nothing;
        }

        return html`
            <div class="meta-line ${isInline ? 'idle-meta-row' : ''}">
                ${entries.map((entry, idx) => {
                    const next = entries[idx + 1];
                    const showDot = Boolean(next) && (entry.kind === 'badge' || entry.kind === 'text');
                    return html`
                        ${entry.tpl}
                        ${showDot ? html`<span class="idle-dot meta-dot">•</span>` : nothing}
                    `;
                })}
            </div>
        `;
    }

    private _startIdleTimer(): void {
        this._stopIdleTimer();
        if (!this._config?.idle_backdrop_cycle || this._idleItems.length <= 1) return;
        const rawInterval = Number(this._config.idle_cycle_interval);
        const intervalSec = Math.max(5, !isNaN(rawInterval) && rawInterval > 0 ? rawInterval : 20);
        this._idleTimer = window.setInterval(() => {
            this._advanceIdleSlide();
        }, intervalSec * 1000);
    }

    private _stopIdleTimer(): void {
        if (this._idleTimer) {
            clearInterval(this._idleTimer);
            this._idleTimer = undefined;
        }
    }

    private _advanceIdleSlide(): void {
        if (!this.isConnected || !this._config?.idle_backdrop_cycle || this._idleItems.length <= 1) return;
        this._prevIdleIndex = this._currentIdleIndex;
        this._currentIdleIndex = (this._currentIdleIndex + 1) % this._idleItems.length;
        this._idleFadeOut = true;
        this.requestUpdate();

        // Preload upcoming slide
        const nextNextIdx = (this._currentIdleIndex + 1) % this._idleItems.length;
        const nextItem = this._idleItems[nextNextIdx];
        if (nextItem) {
            const isCard = this._config?.idle_display_mode === 'card';
            if (isCard && nextItem.poster_url) {
                const posterImg = new Image();
                posterImg.src = addImageParams(nextItem.poster_url, 320);
            }
            const backdropSrc = nextItem.backdrop_url || nextItem.poster_url;
            if (backdropSrc) {
                const bgImg = new Image();
                bgImg.src = addImageParams(backdropSrc, 960);
            }
        }

        setTimeout(() => {
            this._prevIdleIndex = null;
            this._idleFadeOut = false;
            this.requestUpdate();
        }, 850);
    }

    private async _fetchIdleLibraryItems(): Promise<void> {
        if (!this.hass || this._fetchingIdleItems) return;
        this._fetchingIdleItems = true;

        try {
            const source = this._config?.idle_content_source || 'random';

            // 1. Direct sensor extraction for static latest spotlights
            if (source === 'latest_movie' || source === 'latest_episode' || source === 'latest_both') {
                const items: MediaItem[] = [];
                if (source === 'latest_movie' || source === 'latest_both') {
                    const movie = this._getItemFromLatestSensor('movie');
                    if (movie) items.push(movie);
                }
                if (source === 'latest_episode' || source === 'latest_both') {
                    const ep = this._getItemFromLatestSensor('episode');
                    if (ep) items.push(ep);
                }

                if (items.length > 0) {
                    this._idleItems = items;
                    this._currentIdleIndex = 0;
                    this._prevIdleIndex = null;
                    this._idleFadeOut = false;
                    this._startIdleTimer();
                    this.requestUpdate();
                    return;
                }
                // Fallback to WebSocket get_items if sensor not present
            }

            const configEntity = this._config?.entity || '';
            let libraryEntity = Object.keys(this.hass?.states || {}).find(
                e => e.startsWith('sensor.jellyha') && e.endsWith('_library')
            );
            if (configEntity.startsWith('media_player.')) {
                const nameWithoutDomain = configEntity.replace(/^media_player\./, '');
                const prefix = nameWithoutDomain.includes('_') ? nameWithoutDomain.substring(0, nameWithoutDomain.lastIndexOf('_')) : nameWithoutDomain;
                const scoped = `sensor.${prefix}_library`;
                if (this.hass?.states[scoped]) libraryEntity = scoped;
            }

            const mediaTypeFilter = (source === 'movies' || source === 'series')
                ? source
                : (this._config.idle_media_type || 'both');
            const isCardMode = this._config.idle_display_mode === 'card';
            const limit = Math.max(1, this._config.idle_recent_limit || 15);

            let res: { items: MediaItem[] } | null = null;
            if (source === 'recent') {
                let itemTypes = ['Movie', 'Series'];
                if (mediaTypeFilter === 'movies') itemTypes = ['Movie'];
                else if (mediaTypeFilter === 'series') itemTypes = ['Series'];
                else if (mediaTypeFilter === 'movies_episodes') itemTypes = ['Movie', 'Episode'];
                else if (mediaTypeFilter === 'episodes') itemTypes = ['Episode'];

                try {
                    const latestMsg: any = {
                        type: 'jellyha/get_latest_items',
                        item_types: itemTypes,
                        limit: Math.max(limit * 3, 100),
                    };
                    if (libraryEntity) latestMsg.server_entity_id = libraryEntity;
                    if (configEntity) latestMsg.entity_id = configEntity;
                    res = await this.hass.callWS<{ items: MediaItem[] }>(latestMsg);
                } catch (e) {
                    console.warn('[JellyHA] get_latest_items failed, falling back to get_items:', e);
                }
            }

            if (!res || !Array.isArray(res.items) || res.items.length === 0) {
                const wsMsg: any = {
                    type: 'jellyha/get_items',
                };
                if (libraryEntity) wsMsg.server_entity_id = libraryEntity;
                if (configEntity) wsMsg.entity_id = configEntity;

                res = await this.hass.callWS<{ items: MediaItem[] }>(wsMsg);
            }

            if (res && Array.isArray(res.items) && res.items.length > 0) {
                let filtered = res.items.filter(it => {
                    if (isCardMode) {
                        return !!it.poster_url || !!it.backdrop_url;
                    }
                    return !!it.backdrop_url;
                });

                if (mediaTypeFilter === 'movies') {
                    filtered = filtered.filter(it => it.type === 'Movie');
                } else if (mediaTypeFilter === 'series') {
                    filtered = filtered.filter(it => it.type === 'Series' || it.type === 'Episode');
                } else if (mediaTypeFilter === 'movies_episodes') {
                    filtered = filtered.filter(it => it.type === 'Movie' || it.type === 'Episode');
                } else if (mediaTypeFilter === 'episodes') {
                    filtered = filtered.filter(it => it.type === 'Episode');
                }

                if (filtered.length > 0) {
                    if (source === 'recent') {
                        filtered.sort((a, b) => {
                            const timeA = a.date_added ? new Date(a.date_added).getTime() : 0;
                            const timeB = b.date_added ? new Date(b.date_added).getTime() : 0;
                            return timeB - timeA;
                        });
                        const limit = Math.max(1, this._config.idle_recent_limit || 15);
                        let sliced = filtered.slice(0, limit);

                        if (mediaTypeFilter === 'movies_episodes') {
                            const hasMovie = sliced.some(it => it.type === 'Movie');
                            const hasEp = sliced.some(it => it.type === 'Episode');
                            if (!hasMovie) {
                                const latestMovie = filtered.find(it => it.type === 'Movie');
                                if (latestMovie) sliced.push(latestMovie);
                            }
                            if (!hasEp) {
                                const latestEp = filtered.find(it => it.type === 'Episode');
                                if (latestEp) sliced.push(latestEp);
                            }
                        } else if (mediaTypeFilter === 'both') {
                            const hasMovie = sliced.some(it => it.type === 'Movie');
                            const hasSeries = sliced.some(it => it.type === 'Series');
                            if (!hasMovie) {
                                const latestMovie = filtered.find(it => it.type === 'Movie');
                                if (latestMovie) sliced.push(latestMovie);
                            }
                            if (!hasSeries) {
                                const latestSeries = filtered.find(it => it.type === 'Series');
                                if (latestSeries) sliced.push(latestSeries);
                            }
                        }
                        this._idleItems = sliced;
                    } else if (source === 'latest_movie') {
                        const movie = filtered.find(it => it.type === 'Movie');
                        this._idleItems = movie ? [movie] : filtered.slice(0, 1);
                    } else if (source === 'latest_episode') {
                        const ep = filtered.find(it => it.type === 'Episode' || it.type === 'Series');
                        this._idleItems = ep ? [ep] : filtered.slice(0, 1);
                    } else {
                        this._idleItems = this._shuffleArray(filtered);
                    }

                    this._currentIdleIndex = 0;
                    this._prevIdleIndex = null;
                    this._idleFadeOut = false;
                    this._startIdleTimer();
                    this.requestUpdate();
                }
            }
        } catch (err) {
            console.warn('[JellyHA] Failed to fetch library items for idle showcase:', err);
        } finally {
            this._fetchingIdleItems = false;
        }
    }

    private _shuffleArray<T>(array: T[]): T[] {
        const shuffled = [...array];
        for (let i = shuffled.length - 1; i > 0; i--) {
            const j = Math.floor(Math.random() * (i + 1));
            [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
        }
        return shuffled;
    }

    private _renderError(error: string): TemplateResult {
        return html`
            <ha-card class="error-state">
                <div class="card-content">
                    <p>${error}</p>
                </div>
            </ha-card>
        `;
    }

    private _extractItemId(stateObj: HassEntity): string | null {
        const attributes = stateObj.attributes as unknown as NowPlayingSensorData;
        if (attributes.item_id) return String(attributes.item_id);

        const contentId = (stateObj.attributes as any).media_content_id || '';
        const entityPic = (stateObj.attributes as any).entity_picture || '';
        const uuidPattern = '[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';

        // Match direct Jellyfin (/Videos/<uuid>, /Items/<uuid>, /Audio/<uuid>) or JellyHA stream proxy (/api/jellyha/stream/<entry>/(?:Videos|Audio)?/<uuid>)
        const vidMatch = contentId.match(
            new RegExp(`(?:Videos|Items|Audio|stream\\/[a-zA-Z0-9_-]+(?:\\/(?:Videos|Audio))?)\\/(${uuidPattern})`, 'i')
        );
        if (vidMatch && vidMatch[1]) return vidMatch[1];

        // Match direct /Items/<uuid>/... or signed proxy /api/jellyha/image/<entry>/<uuid>/...
        const picMatch = entityPic.match(
            new RegExp(`(?:Items|image\\/[a-zA-Z0-9_-]+)\\/(${uuidPattern})`, 'i')
        );
        if (picMatch && picMatch[1]) return picMatch[1];

        return null;
    }

    private _extractHlsToken(stateObj: HassEntity): string | null {
        const contentId = (stateObj.attributes as any).media_content_id || '';
        const hlsMatch = contentId.match(/\/api\/jellyha\/hls\/([a-zA-Z0-9_-]+)\//i);
        return hlsMatch && hlsMatch[1] ? hlsMatch[1] : null;
    }

    private async _fetchMissingMetadata(itemId: string): Promise<void> {
        if (!itemId || this._resolvedMetadata[itemId] || this._fetchingMetadataId === itemId) return;
        this._fetchingMetadataId = itemId;
        try {
            const libraryEntity = Object.keys(this.hass?.states || {}).find(
                e => e.startsWith('sensor.jellyha') && e.endsWith('_library')
            );
            const wsMsg: any = {
                type: 'jellyha/get_item',
                item_id: itemId,
            };
            if (libraryEntity) {
                wsMsg.server_entity_id = libraryEntity;
            }
            const res: any = await this.hass.callWS(wsMsg);
            if (res && res.item) {
                this._resolvedMetadata[itemId] = res.item;
            } else {
                this._resolvedMetadata[itemId] = {};
            }
            this.requestUpdate();
            this._checkLayout();
        } catch (e) {
            // WS call failed, ignore
        } finally {
            this._fetchingMetadataId = null;
        }
    }

    private async _fetchMissingMetadataByHlsToken(hlsToken: string): Promise<void> {
        if (!hlsToken || this._resolvedMetadata[hlsToken] || this._fetchingMetadataId === hlsToken) return;
        this._fetchingMetadataId = hlsToken;
        try {
            const res: any = await this.hass.callWS({
                type: 'jellyha/get_item',
                hls_token: hlsToken,
            });
            if (res && res.item) {
                this._resolvedMetadata[hlsToken] = res.item;
            } else {
                this._resolvedMetadata[hlsToken] = {};
            }
            this.requestUpdate();
            this._checkLayout();
        } catch (e) {
            // WS call failed, ignore
        } finally {
            this._fetchingMetadataId = null;
        }
    }

    private _resolveImages(stateObj: HassEntity, cachedItem?: any): { seriesImageUrl?: string; episodeImageUrl?: string } {
        const attributes = stateObj.attributes as unknown as NowPlayingSensorData;
        let seriesImageUrl = attributes.series_image_url || cachedItem?.series_poster_url;
        let episodeImageUrl = attributes.image_url || cachedItem?.poster_url || cachedItem?.image_url;

        // Determine if this is an episode / TV series item
        const mediaType = ((attributes.media_type || cachedItem?.type || (stateObj.attributes as any).media_content_type) || '').toLowerCase();
        const seriesTitle = attributes.series_title || (stateObj.attributes as any).media_series_title || cachedItem?.series_name;
        const episodeTitle = attributes.title || (stateObj.attributes as any).media_title || cachedItem?.name;
        const isEpisode = mediaType === 'episode' || mediaType === 'tvshow' || !!seriesTitle || (stateObj.attributes as any).media_season !== undefined || cachedItem?.season !== undefined;

        const contentId = (stateObj.attributes as any).media_content_id || '';
        const entityPic = (stateObj.attributes as any).entity_picture || '';
        const cacheKey = attributes.item_id || cachedItem?.id || contentId || seriesTitle || stateObj.entity_id;

        // Check if previously resolved in memory
        if (cacheKey && this._resolvedImages[cacheKey]) {
            if (!seriesImageUrl) seriesImageUrl = this._resolvedImages[cacheKey].seriesImageUrl;
            if (!episodeImageUrl) episodeImageUrl = this._resolvedImages[cacheKey].episodeImageUrl;
        }

        // If not an episode, or both already resolved, return
        if (!isEpisode || (seriesImageUrl && episodeImageUrl)) {
            return { seriesImageUrl, episodeImageUrl };
        }

        // If cachedItem has series_poster_url or poster_url, use them directly
        if (cachedItem) {
            if (cachedItem.series_poster_url && !seriesImageUrl) seriesImageUrl = cachedItem.series_poster_url;
            if ((cachedItem.poster_url || cachedItem.image_url) && !episodeImageUrl) episodeImageUrl = cachedItem.poster_url || cachedItem.image_url;
        }

        // Try to parse proxied JellyHA image URL from entity_picture (never extract or forward raw API keys)
        const proxyPicMatch = entityPic.match(/(?:Items|image\/[a-zA-Z0-9_-]+)\/([a-zA-Z0-9_-]+)/i);
        const picId = proxyPicMatch ? proxyPicMatch[1] : null;
        const epId = attributes.item_id || null;

        if (proxyPicMatch) {
            if (picId && epId && picId !== epId && !seriesImageUrl) {
                // picId differs from episode ID -> entity_picture is the Series poster
                seriesImageUrl = entityPic;
            } else if (!episodeImageUrl) {
                episodeImageUrl = entityPic;
            }
        }

        // Save what we have in cache
        if (cacheKey && (seriesImageUrl || episodeImageUrl)) {
            this._resolvedImages[cacheKey] = {
                ...this._resolvedImages[cacheKey],
                ...(seriesImageUrl ? { seriesImageUrl } : {}),
                ...(episodeImageUrl ? { episodeImageUrl } : {}),
            };
        }

        // If either seriesImageUrl or episodeImageUrl is still missing for an episode, query Jellyfin via WebSocket
        if (isEpisode && (!seriesImageUrl || !episodeImageUrl) && this._fetchingImageKey !== cacheKey) {
            this._fetchMissingImages(seriesTitle, episodeTitle, cacheKey);
        }

        return { seriesImageUrl, episodeImageUrl };
    }

    private async _fetchMissingImages(seriesTitle?: string, episodeTitle?: string, cacheKey?: string): Promise<void> {
        if (!cacheKey) return;
        this._fetchingImageKey = cacheKey;
        try {
            // 1. Try querying episode title first (returns both episode still and series poster!)
            if (episodeTitle) {
                const res: any = await this.hass.callWS({
                    type: 'jellyha/search_media',
                    query: episodeTitle,
                    media_type: 'Episode',
                    limit: 1,
                });
                const items = res?.items;
                if (items && items.length > 0) {
                    const item = items[0];
                    const epImg = item.poster_url || item.image_url;
                    const seriesImg = item.series_poster_url;
                    if (epImg || seriesImg) {
                        this._resolvedImages[cacheKey] = {
                            ...this._resolvedImages[cacheKey],
                            ...(epImg ? { episodeImageUrl: epImg } : {}),
                            ...(seriesImg ? { seriesImageUrl: seriesImg } : {}),
                        };
                        this.requestUpdate();
                        return;
                    }
                }
            }

            // 2. If series image is still missing, query series title
            if (seriesTitle && !this._resolvedImages[cacheKey]?.seriesImageUrl) {
                const res: any = await this.hass.callWS({
                    type: 'jellyha/search_media',
                    query: seriesTitle,
                    media_type: 'Series',
                    limit: 1,
                });
                const items = res?.items;
                if (items && items.length > 0) {
                    const seriesImg = items[0].poster_url || items[0].series_poster_url || items[0].image_url;
                    if (seriesImg) {
                        this._resolvedImages[cacheKey] = {
                            ...this._resolvedImages[cacheKey],
                            seriesImageUrl: seriesImg,
                        };
                        this.requestUpdate();
                    }
                }
            }
        } catch (e) {
            // Silently ignore if WS search fails
        } finally {
            this._fetchingImageKey = null;
        }
    }

    private _supportsRemote(stateObj?: HassEntity | null): boolean {
        if (!stateObj) return false;
        if (this._config.show_controls === false) return false;
        const attrs = stateObj.attributes as any;
        const isMediaPlayer = stateObj.entity_id.startsWith('media_player.');
        if (isMediaPlayer && attrs.supported_features !== undefined && attrs.supported_features === 0) {
            return false;
        }
        return true;
    }

    private async _handleControl(command: string): Promise<void> {
        this._haptic('light');
        const entityId = this._config.entity;
        const stateObj = this.hass.states[entityId];
        if (!stateObj || !this._supportsRemote(stateObj)) return;
        const isMediaPlayer = entityId.startsWith('media_player.');

        if (command === 'Pause' || command === 'Unpause' || command === 'Play' || command === 'PlayPause') {
            const currentPaused = isMediaPlayer
                ? stateObj.state === 'paused'
                : Boolean((stateObj.attributes as any).is_paused);
            const nextPaused =
                command === 'Pause' ? true :
                command === 'PlayPause' ? !currentPaused :
                false;
            const frozenPos = nextPaused ? this._getCurrentPositionSeconds(stateObj) : null;
            this._setOptimisticPaused(nextPaused, frozenPos);
        }

        if (isMediaPlayer) {
            let service = '';
            if (command === 'Pause') service = 'media_pause';
            else if (command === 'Unpause' || command === 'Play') service = 'media_play';
            else if (command === 'PlayPause') service = 'media_play_pause';
            else if (command === 'Stop') service = 'media_stop';
            else if (command === 'NextTrack') service = 'media_next_track';
            else if (command === 'PreviousTrack') service = 'media_previous_track';

            if (service) {
                await this.hass.callService('media_player', service, {
                    entity_id: entityId
                });
                return;
            }
        }

        const sessionId = stateObj?.attributes.session_id;
        if (!sessionId) return;

        await this.hass.callService('jellyha', 'session_control', {
            entity_id: entityId,
            session_id: sessionId,
            command: command
        });
    }

    private async _handleRepeatMode(sessionId: string, currentMode: string): Promise<void> {
        let nextMode = 'RepeatAll';
        let nextHaMode = 'all';
        if (currentMode === 'RepeatAll' || currentMode === 'all') {
            nextMode = 'RepeatOne';
            nextHaMode = 'one';
        } else if (currentMode === 'RepeatOne' || currentMode === 'one') {
            nextMode = 'RepeatNone';
            nextHaMode = 'off';
        }

        const entityId = this._config.entity;
        if (entityId.startsWith('media_player.')) {
            await this.hass.callService('media_player', 'repeat_set', {
                entity_id: entityId,
                repeat: nextHaMode
            });
            return;
        }

        await this.hass.callService('jellyha', 'session_general_command', {
            entity_id: entityId,
            session_id: sessionId,
            command: 'SetRepeatMode',
            arguments: { RepeatMode: nextMode }
        });
    }

    private _haptic(type: 'selection' | 'light' | 'medium' | 'heavy' | 'success' | 'warning' | 'failure' = 'selection') {
        const event = new CustomEvent('haptic', {
            detail: type,
            bubbles: true,
            composed: true
        });
        this.dispatchEvent(event);
    }

    private async _handleFavoriteToggle(itemId: string, currentStatus: boolean): Promise<void> {
        this._haptic();
        const newStatus = !currentStatus;

        // Apply optimistic update immediately
        this._optimisticFavorites[itemId] = newStatus;
        this.requestUpdate();

        await this.hass.callService('jellyha', 'update_favorite', {
            entity_id: this._config.entity,
            item_id: itemId,
            is_favorite: newStatus
        });
    }

    private get _targetPowerEntity(): string | undefined {
        return resolveTargetPowerEntity(this._config);
    }

    private _getActiveSegment(
        stateObj: HassEntity,
        cachedItem: any,
        currentPositionSeconds: number
    ): { type: string; label: string; endSeconds: number } | null {
        const attributes = stateObj.attributes as unknown as NowPlayingSensorData;
        const labelMap: Record<string, string> = {
            intro: 'Skip Intro',
            outro: 'Skip Outro',
        };

        const rawType = attributes.media_segment_type;
        const rawEnd = attributes.segment_end_seconds;
        if (rawType && typeof rawEnd === 'number' && rawEnd > 0) {
            const key = String(rawType).toLowerCase();
            if (labelMap[key]) {
                return { type: rawType, label: labelMap[key], endSeconds: rawEnd };
            }
        }

        const segments = cachedItem?.media_segments;
        if (Array.isArray(segments) && currentPositionSeconds >= 0) {
            for (const seg of segments) {
                const start = Number(seg?.start_seconds ?? -1);
                const end = Number(seg?.end_seconds ?? -1);
                const key = String(seg?.type || '').toLowerCase();
                if (labelMap[key] && start >= 0 && end > start && currentPositionSeconds >= start && currentPositionSeconds < end) {
                    return { type: seg.type, label: labelMap[key], endSeconds: end };
                }
            }
        }

        return null;
    }

    private _renderSkipSegmentPill(
        stateObj: HassEntity,
        cachedItem: any,
        currentPositionSeconds: number,
        supportsRemote: boolean,
        wrapInRow = false
    ): TemplateResult | typeof nothing {
        if (!supportsRemote || this._config.show_skip_segment === false) return nothing;
        const segment = this._getActiveSegment(stateObj, cachedItem, currentPositionSeconds);
        if (!segment) return nothing;

        const button = html`
            <button
                type="button"
                class="skip-segment-pill ${this._skippingSegment ? 'skipping' : ''}"
                ?disabled=${this._skippingSegment}
                @click=${(e: Event) => this._handleSkipSegment(e, stateObj, segment.endSeconds)}
                title="${segment.label}"
            >
                ${this._skippingSegment ? html`<ha-icon icon="mdi:loading"></ha-icon>` : nothing}
                <span>${segment.label}</span>
            </button>
        `;

        return wrapInRow ? html`<div class="skip-segment-row">${button}</div>` : button;
    }

    private async _handleSkipSegment(e: Event, stateObj: HassEntity, endSeconds: number): Promise<void> {
        e.stopPropagation();
        if (this._skippingSegment) return;
        this._haptic('light');
        this._skippingSegment = true;
        try {
            const attributes = stateObj.attributes as unknown as NowPlayingSensorData;
            const serviceData: Record<string, any> = {
                entity_id: stateObj.entity_id,
                end_seconds: endSeconds,
            };
            if (attributes.session_id) {
                serviceData.session_id = attributes.session_id;
            }
            await this.hass.callService('jellyha', 'skip_segment', serviceData);
        } catch (err) {
            console.warn('[JellyHA] Skip segment failed:', err);
        } finally {
            setTimeout(() => {
                this._skippingSegment = false;
            }, 600);
        }
    }

    private _getTransferTargets(sourceEntityId: string): Array<{ entity_id: string; name: string; subtitle?: string; state: string; icon: string }> {
        if (!this.hass?.states) return [];

        const sourceState = this.hass.states[sourceEntityId];
        const sourceType = String((sourceState?.attributes as any)?.media_content_type || '').toLowerCase();
        const isMusic = sourceType === 'music' || sourceType === 'audio';

        const configured = this._config.transfer_targets;
        let candidateIds: string[];
        if (Array.isArray(configured) && configured.length > 0) {
            candidateIds = configured.filter((id) => id && id !== sourceEntityId && Boolean(this.hass.states[id]));
        } else {
            candidateIds = Object.keys(this.hass.states).filter((id) => {
                if (!id.startsWith('media_player.') || id === sourceEntityId) return false;
                if (id.endsWith('_library_browser') || id.endsWith('_media_browser')) return false;
                const st = this.hass.states[id];
                if (!st || st.state === 'unavailable') return false;
                const attrs = (st.attributes || {}) as Record<string, any>;
                const isMusicAssistant = attrs.mass_player_type !== undefined || attrs.app_id === 'music_assistant';
                if (!isMusic && isMusicAssistant) return false;
                const isJellyhaDevice = id.startsWith('media_player.jellyha_device_');
                const isCastOrSpeaker =
                    Boolean(attrs.app_id !== undefined) ||
                    attrs.device_class === 'tv' ||
                    attrs.device_class === 'speaker' ||
                    Boolean((attrs.supported_features || 0) & 512); // PLAY_MEDIA
                return isJellyhaDevice || isCastOrSpeaker;
            });
        }

        const mapped = candidateIds
            .map((id) => {
                const st = this.hass.states[id];
                const attrs = (st?.attributes || {}) as Record<string, any>;
                const name = String(attrs.friendly_name || attrs.device_name || id);
                const isJellyha = id.startsWith('media_player.jellyha_');
                const isCast = attrs.app_id !== undefined || id.toLowerCase().includes('chromecast') || id.toLowerCase().includes('cast');
                const icon = attrs.icon || (isJellyha ? 'mdi:television-play' : isCast ? 'mdi:cast' : attrs.device_class === 'tv' ? 'mdi:television' : 'mdi:cast');
                return { entity_id: id, name, state: st?.state || 'unknown', icon, subtitle: undefined as string | undefined };
            })
            .sort((a, b) => a.name.localeCompare(b.name));

        // Disambiguate targets that share the same friendly_name (e.g. Chromecast vs TV remote)
        const nameCounts = new Map<string, number>();
        for (const item of mapped) {
            const key = item.name.toLowerCase();
            nameCounts.set(key, (nameCounts.get(key) || 0) + 1);
        }
        for (const item of mapped) {
            if ((nameCounts.get(item.name.toLowerCase()) || 0) > 1) {
                item.subtitle = item.entity_id.replace(/^media_player\./, '');
            }
        }

        return mapped;
    }

    private _renderAudioTrackSelector(stateObj: HassEntity): TemplateResult | typeof nothing {
        if (this._config?.show_audio_track_selector === false) return nothing;
        const attributes = stateObj.attributes as unknown as NowPlayingSensorData;
        const modes = Array.isArray(attributes.sound_mode_list) ? attributes.sound_mode_list : [];
        const mediaType = String(
            attributes.media_type || (stateObj.attributes as any).media_content_type || ''
        ).toLowerCase();

        if (
            !stateObj.entity_id.startsWith('media_player.') ||
            !attributes.session_id ||
            modes.length < 2 ||
            attributes.supports_remote_control === false ||
            mediaType === 'audio' ||
            mediaType === 'music' ||
            !this._supportsRemote(stateObj)
        ) {
            return nothing;
        }

        const selectedMode = this._selectingAudioMode || attributes.sound_mode;
        const hasSelectedMode = Boolean(selectedMode && modes.includes(selectedMode));
        const busy = this._selectingAudioMode !== null;

        return html`
            <div class="audio-track-selector">
                <ha-icon class="audio-track-icon" icon="mdi:headphones"></ha-icon>
                <select
                    class="audio-track-select"
                    aria-label="Audio track"
                    title="${selectedMode ? `Audio track: ${selectedMode}` : 'Select audio track'}"
                    .value=${hasSelectedMode && selectedMode ? selectedMode : ''}
                    ?disabled=${busy}
                    @click=${(event: Event) => event.stopPropagation()}
                    @change=${(event: Event) => this._handleAudioTrackSelection(event, stateObj)}
                >
                    ${!hasSelectedMode ? html`<option value="" ?selected=${!hasSelectedMode} disabled>Audio track</option>` : nothing}
                    ${modes.map((mode) => html`<option value=${mode} ?selected=${mode === selectedMode}>${mode}</option>`)}
                </select>
                <ha-icon class="audio-track-chevron" icon="mdi:chevron-down"></ha-icon>
            </div>
        `;
    }

    private async _handleAudioTrackSelection(
        event: Event,
        stateObj: HassEntity
    ): Promise<void> {
        const select = event.currentTarget as HTMLSelectElement | null;
        if (!select) return;

        const attributes = stateObj.attributes as unknown as NowPlayingSensorData;
        const previousMode = attributes.sound_mode || '';
        const nextMode = select.value;
        if (!nextMode || nextMode === previousMode || this._selectingAudioMode !== null) {
            select.value = previousMode;
            return;
        }

        this._haptic('light');
        this._selectingAudioMode = nextMode;
        try {
            await this.hass.callService('media_player', 'select_sound_mode', {
                entity_id: stateObj.entity_id,
                sound_mode: nextMode,
            });
        } catch (error) {
            console.warn('JellyHA: Failed to select audio track', error);
            select.value = previousMode;
        } finally {
            this._selectingAudioMode = null;
        }
    }

    private _renderTransferButton(stateObj: HassEntity): TemplateResult | typeof nothing {
        if (this._config.show_transfer_button === false) return nothing;
        const targets = this._getTransferTargets(stateObj.entity_id);
        if (targets.length === 0) return nothing;

        return html`
            <button
                type="button"
                class="header-action-btn transfer-btn ${this._transferMenuOpen ? 'active' : ''}"
                title="Move playback to another device"
                @click=${(e: Event) => {
                    e.stopPropagation();
                    this._haptic('light');
                    this._transferError = null;
                    this._transferMenuOpen = !this._transferMenuOpen;
                }}
            >
                <ha-icon icon="${this._transferringTarget ? 'mdi:loading' : 'mdi:cast-connected'}"></ha-icon>
            </button>
        `;
    }

    private _renderTransferPopover(stateObj: HassEntity): TemplateResult | typeof nothing {
        if (!this._transferMenuOpen) return nothing;
        const targets = this._getTransferTargets(stateObj.entity_id);
        if (targets.length === 0) return nothing;

        return html`
            <div class="transfer-backdrop" @click=${(e: Event) => { e.stopPropagation(); this._transferMenuOpen = false; this._transferError = null; }}></div>
            <div class="transfer-popover" @click=${(e: Event) => e.stopPropagation()}>
                <div class="transfer-popover-header">Move playback to</div>
                ${this._transferError ? html`<div class="transfer-error">${this._transferError}</div>` : nothing}
                <div class="transfer-target-list">
                    ${targets.map((t) => html`
                        <button
                            type="button"
                            class="transfer-target-item ${this._transferringTarget === t.entity_id ? 'busy' : ''}"
                            ?disabled=${Boolean(this._transferringTarget)}
                            @click=${(e: Event) => this._handleTransferToTarget(e, stateObj.entity_id, t.entity_id)}
                        >
                            <ha-icon icon="${this._transferringTarget === t.entity_id ? 'mdi:loading' : t.icon}"></ha-icon>
                            <span class="transfer-target-text">
                                <span class="transfer-target-name">${t.name}</span>
                                ${t.subtitle ? html`<span class="transfer-target-sub">${t.subtitle}</span>` : nothing}
                            </span>
                            <span class="transfer-status-dot ${t.state === 'playing' ? 'playing' : (t.state === 'idle' || t.state === 'paused' ? 'ready' : 'off')}"></span>
                        </button>
                    `)}
                </div>
            </div>
        `;
    }

    private async _handleTransferToTarget(e: Event, sourceEntityId: string, targetEntityId: string): Promise<void> {
        e.stopPropagation();
        if (this._transferringTarget) return;
        this._haptic('medium');
        this._transferError = null;
        this._transferringTarget = targetEntityId;
        try {
            await this.hass.callService('jellyha', 'transfer_playback', {
                source_entity_id: sourceEntityId,
                target_entity_id: targetEntityId,
                source_action: 'stop',
                rewind_seconds: 2,
            });
            this._transferMenuOpen = false;
        } catch (err: any) {
            console.warn('[JellyHA] Transfer playback failed:', err);
            this._transferError = err?.message || 'Transfer failed';
        } finally {
            this._transferringTarget = null;
        }
    }

    private async _handlePowerClick(e: Event): Promise<void> {
        e.stopPropagation();
        this._haptic('light');
        const powerEntity = this._targetPowerEntity;
        if (!powerEntity || !this.hass) return;

        const stateInfo = resolvePowerState(this.hass, powerEntity, this._config?.power_state_entity);

        // If currently ON or if media is playing and stop_on_power_off is enabled (default true), stop Jellyfin session
        if ((stateInfo.isOn || !stateInfo.isStateless) && this._config.stop_on_power_off !== false) {
            const entityId = this._config.entity;
            const stateObj = this.hass.states[entityId];
            if (stateObj && (stateObj.state === 'playing' || stateObj.state === 'paused')) {
                await this._handleControl('Stop');
            }
        }

        this._powerActivating = true;
        this.requestUpdate();
        setTimeout(() => {
            this._powerActivating = false;
            this.requestUpdate();
        }, 200);
        await callPowerAction(this.hass, powerEntity, this._config?.power_state_entity);
    }

    private _handlePowerKeydown(e: KeyboardEvent): void {
        if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            this._handlePowerClick(e);
        }
    }

    private _renderPowerButton(): TemplateResult | typeof nothing {
        const powerEntity = this._targetPowerEntity;
        const showPower = this._config?.show_power_button !== false && this._config?.show_power !== false;
        if (!powerEntity || !showPower || !this.hass) return nothing;

        const stateInfo = resolvePowerState(this.hass, powerEntity, this._config?.power_state_entity);
        const stateClass = stateInfo.isStateless ? 'stateless-ready' : (stateInfo.isOn ? 'is-on' : 'is-off');
        const activatingClass = this._powerActivating ? 'activating' : '';
        const titleText = stateInfo.isOn ? 'Power Off' : 'Power On';

        return html`
            <div
                class="power-btn-hit-area"
                role="button"
                tabindex="0"
                aria-label=${titleText}
                title=${titleText}
                @click=${this._handlePowerClick}
                @keydown=${this._handlePowerKeydown}
            >
                <ha-icon-button
                    class="power-btn ${stateClass} ${activatingClass}"
                    .label=${titleText}
                    tabindex="-1"
                >
                    <ha-icon icon="mdi:power"></ha-icon>
                </ha-icon-button>
            </div>
        `;
    }

    private _renderRouletteButton(): TemplateResult | typeof nothing {
        if (!this.hass || this._config?.show_roulette === false) return nothing;
        const lang = this.hass.locale?.language || this.hass.language || 'en';
        const titleText = localize(lang, 'roulette.title') || 'Movie Roulette';

        return html`
            <div
                class="power-btn-hit-area roulette-btn-hit-area"
                role="button"
                tabindex="0"
                aria-label=${titleText}
                title=${titleText}
                @click=${(e: Event) => {
                    e.stopPropagation();
                    this._haptic('light');
                    void this._openRoulette();
                }}
                @keydown=${(e: KeyboardEvent) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        e.stopPropagation();
                        this._haptic('light');
                        void this._openRoulette();
                    }
                }}
            >
                <ha-icon-button
                    class="power-btn roulette-btn"
                    .label=${titleText}
                    tabindex="-1"
                >
                    <ha-icon icon="mdi:dice-multiple"></ha-icon>
                </ha-icon-button>
            </div>
        `;
    }

    private _resolveRouletteLibraryEntity(): string | undefined {
        if (!this.hass) return undefined;
        if (this._config?.roulette_entity && this.hass.states[this._config.roulette_entity]) {
            return this._config.roulette_entity;
        }
        const configEntity = this._config?.entity || '';
        const entityBase = resolveInstanceSensorBase(configEntity);
        if (entityBase) {
            const scoped = [
                `${entityBase}_library`,
                `${entityBase}_movies`,
                `${entityBase}_media_library`,
            ].find((id) => Boolean(this.hass.states[id]));
            if (scoped) return scoped;
        }
        return Object.keys(this.hass.states).find(
            (id) =>
                id.startsWith('sensor.') &&
                (id.endsWith('_library') || id.endsWith('_movies')) &&
                Boolean(this.hass.states[id]?.attributes?.entry_id)
        );
    }

    private _getEffectivePlayTargets(): PlayTarget[] {
        if (this._config?.enable_custom_play_actions) {
            return this._config.modal_play_actions || [];
        }

        const lang = this.hass?.locale?.language || this.hass?.language || 'en';
        const targets: PlayTarget[] = [];

        if (this._config?.default_cast_device) {
            targets.push({
                type: 'cast',
                name: 'Cast to Chromecast',
                device: this._config.default_cast_device,
                icon: 'mdi:cast',
            });
        }

        if (this._config?.default_client_device) {
            targets.push({
                type: 'client',
                name: localize(lang, 'editor.action_play_client') || 'Play on Jellyfin Client',
                device: this._config.default_client_device,
                icon: 'mdi:television-play',
            });
        }

        // Smart default: if neither cast nor client device is explicitly set, auto-target this card's own media_player
        if (!this._config?.default_cast_device && !this._config?.default_client_device && this._config?.entity?.startsWith('media_player.')) {
            const eid = this._config.entity;
            const entityEntry = (this.hass as any)?.entities?.[eid];
            const platform = entityEntry?.platform;
            const friendlyName = this.hass?.states?.[eid]?.attributes?.friendly_name;
            if (platform === 'cast') {
                targets.push({
                    type: 'cast',
                    name: friendlyName ? `Cast to ${friendlyName}` : 'Cast to Chromecast',
                    device: eid,
                    icon: 'mdi:cast',
                });
            } else if (platform === 'jellyha' || eid.startsWith('media_player.jellyha_')) {
                const uniqueId: string = entityEntry?.unique_id || '';
                if (uniqueId.includes('_device_player_') || (!uniqueId.includes('_media_browser') && !uniqueId.includes('_media_player_'))) {
                    targets.push({
                        type: 'client',
                        name: friendlyName || localize(lang, 'editor.action_play_client') || 'Play on Jellyfin Client',
                        device: eid,
                        icon: 'mdi:television-play',
                    });
                }
            }
        }

        if (this._config?.enable_browser_player !== false) {
            targets.push({
                type: 'browser',
                name: localize(lang, 'modal.play_in_browser') || 'Play in Browser',
                icon: 'mdi:monitor',
            });
        }

        if (this._config?.modal_service) {
            targets.push({
                type: 'script',
                name: getScriptDefaultName(this.hass, this._config.modal_service),
                service: this._config.modal_service,
                service_data: this._config.modal_service_data,
                icon: 'mdi:play',
            });
        }

        return targets;
    }

    private async _openRoulette(): Promise<void> {
        if (!this.hass) return;
        const libraryEntity = this._resolveRouletteLibraryEntity();
        const configEntity = this._config?.entity || '';

        let allItems: MediaItem[] = [];
        const now = Date.now();
        if (this._rouletteItemsCache && now - this._rouletteItemsCache.fetchedAt < 300_000) {
            allItems = this._rouletteItemsCache.items;
        } else {
            try {
                const wsMsg: Record<string, unknown> = { type: 'jellyha/get_items' };
                if (libraryEntity) wsMsg.server_entity_id = libraryEntity;
                if (libraryEntity || configEntity) wsMsg.entity_id = libraryEntity || configEntity;
                const res = await this.hass.callWS<{ items: MediaItem[] }>(wsMsg);
                if (res?.items?.length) {
                    allItems = res.items;
                    this._rouletteItemsCache = { fetchedAt: now, items: res.items };
                }
            } catch (e) {
                console.warn('[JellyHA] Failed to fetch library items for Movie Roulette:', e);
            }
        }

        showJellyHARouletteModal({
            items: allItems,
            playTargets: this._getEffectivePlayTargets(),
            lang: this.hass.locale?.language || this.hass.language || 'en',
            onDetails: (item) => {
                this._showItemDetails(item, true);
            },
        });
    }

    private _showItemDetails(item: MediaItem, fromRoulette = false): void {
        if (!this.hass) return;
        if (!this._detailsModal || !this._detailsModal.isConnected) {
            this._detailsModal = document.createElement('jellyha-item-details-modal') as JellyHAItemDetailsModal;
            document.body.appendChild(this._detailsModal);
        }
        this._detailsModal.hass = this.hass;

        if (fromRoulette) {
            this._detailsModal.addEventListener(
                'closed',
                () => resumeJellyHARouletteModal(),
                { once: true }
            );
        }

        const libraryEntity = this._resolveRouletteLibraryEntity();
        this._detailsModal.showDialog({
            item,
            hass: this.hass,
            defaultCastDevice: this._config?.default_cast_device,
            defaultClientDevice: this._config?.default_client_device,
            serverEntityId: libraryEntity || this._config?.entity,
            subtitleMode: this._config?.subtitle_mode || 'auto',
            subtitleLanguage: this._config?.subtitle_language,
            playTargets: this._getEffectivePlayTargets(),
            showEntityName: this._config?.show_entity_name ?? this._config?.show_modal_entity_name,
        });
    }

    private async _handleToggleMute(): Promise<void> {
        this._haptic('light');
        const targetEntity = this._config?.volume_entity || this._config?.entity;
        if (!targetEntity || !this.hass) return;
        await toggleMute(this.hass, targetEntity);
    }

    private _setOptimisticVolume(entityId: string, percent: number): void {
        if (this._optimisticVolumeTimers[entityId]) {
            clearTimeout(this._optimisticVolumeTimers[entityId]);
            delete this._optimisticVolumeTimers[entityId];
        }
        if (this._optimisticBaseVolume[entityId] === undefined && this.hass?.states[entityId]) {
            const currentLevel = this.hass.states[entityId].attributes?.volume_level;
            if (typeof currentLevel === 'number') {
                this._optimisticBaseVolume[entityId] = Math.round(currentLevel * 100);
            }
        }
        this._optimisticVolume = { ...this._optimisticVolume, [entityId]: percent };
        this.requestUpdate();
        this._optimisticVolumeTimers[entityId] = setTimeout(() => {
            this._clearOptimisticVolume(entityId);
        }, 2000);
    }

    private _clearOptimisticVolume(entityId: string): void {
        if (this._optimisticVolumeTimers[entityId]) {
            clearTimeout(this._optimisticVolumeTimers[entityId]);
            delete this._optimisticVolumeTimers[entityId];
        }
        delete this._optimisticBaseVolume[entityId];
        if (this._optimisticVolume[entityId] !== undefined) {
            const { [entityId]: _, ...rest } = this._optimisticVolume;
            this._optimisticVolume = rest;
            this.requestUpdate();
        }
    }

    private async _handleVolumeStep(deltaPercent: number): Promise<void> {
        this._haptic('light');
        const targetEntity = this._config?.volume_entity || this._config?.entity;
        if (!targetEntity || !this.hass) return;

        const optPercent = this._optimisticVolume[targetEntity];
        const vol = resolveVolumeState(this.hass, this._config?.volume_entity, this._config?.entity, optPercent);
        const currentPct = this._optimisticVolume[targetEntity] ?? vol.volumePercent;
        const nextPct = Math.max(0, Math.min(100, Math.round(currentPct + deltaPercent)));

        this._setOptimisticVolume(targetEntity, nextPct);

        await stepVolume(this.hass, targetEntity, deltaPercent / 100, currentPct / 100);
    }

    private _startVolumeDrag(e: PointerEvent): void {
        e.stopPropagation();
        e.preventDefault();
        const track = (e.currentTarget as HTMLElement).closest('.volume-slider-track') as HTMLElement || (e.currentTarget as HTMLElement);
        if (!track) return;

        track.setPointerCapture(e.pointerId);
        this._isVolumeDragging = true;
        this._haptic('selection');

        const rect = track.getBoundingClientRect();
        const pct = Math.min(100, Math.max(0, Math.round(((e.clientX - rect.left) / rect.width) * 100)));
        this._dragVolumePercent = pct;
        const targetEntity = this._config?.volume_entity || this._config?.entity;
        if (targetEntity) {
            this._optimisticVolume = { ...this._optimisticVolume, [targetEntity]: pct };
        }
        this._lastHapticVolumeTick = Math.floor(pct / 5);
    }

    private _handleVolumeDrag(e: PointerEvent): void {
        if (!this._isVolumeDragging) return;
        e.stopPropagation();
        const track = (e.currentTarget as HTMLElement).closest('.volume-slider-track') as HTMLElement || (e.currentTarget as HTMLElement);
        if (!track) return;

        const rect = track.getBoundingClientRect();
        const pct = Math.min(100, Math.max(0, Math.round(((e.clientX - rect.left) / rect.width) * 100)));
        this._dragVolumePercent = pct;
        const targetEntity = this._config?.volume_entity || this._config?.entity;
        if (targetEntity) {
            this._optimisticVolume = { ...this._optimisticVolume, [targetEntity]: pct };
        }

        // Trigger selection haptic on 5% notches
        const notch = Math.floor(pct / 5);
        if (notch !== this._lastHapticVolumeTick) {
            this._lastHapticVolumeTick = notch;
            this._haptic('selection');
        }
    }

    private async _endVolumeDrag(e: PointerEvent): Promise<void> {
        if (!this._isVolumeDragging) return;
        e.stopPropagation();
        const track = (e.currentTarget as HTMLElement).closest('.volume-slider-track') as HTMLElement || (e.currentTarget as HTMLElement);
        if (track && track.hasPointerCapture(e.pointerId)) {
            track.releasePointerCapture(e.pointerId);
        }

        const finalPercent = this._dragVolumePercent ?? 0;
        this._isVolumeDragging = false;
        this._dragVolumePercent = null;

        const targetEntity = this._config?.volume_entity || this._config?.entity;
        if (targetEntity && this.hass) {
            this._setOptimisticVolume(targetEntity, finalPercent);
            await setVolumeLevel(this.hass, targetEntity, finalPercent / 100);
        }
    }

    private _cancelVolumeDrag(e: PointerEvent): void {
        if (!this._isVolumeDragging) return;
        const track = (e.currentTarget as HTMLElement).closest('.volume-slider-track') as HTMLElement || (e.currentTarget as HTMLElement);
        if (track && track.hasPointerCapture(e.pointerId)) {
            track.releasePointerCapture(e.pointerId);
        }
        this._isVolumeDragging = false;
        this._dragVolumePercent = null;
        const targetEntity = this._config?.volume_entity || this._config?.entity;
        if (targetEntity) {
            this._clearOptimisticVolume(targetEntity);
        }
        this.requestUpdate();
    }

    private _renderVolumeControls(): TemplateResult | typeof nothing {
        const shouldShowVolume = this._config?.show_volume === true || (this._config?.show_volume !== false && Boolean(this._config?.volume_entity));
        if (!shouldShowVolume || !this.hass) return nothing;

        const targetEntity = this._config?.volume_entity || this._config?.entity;
        const optPercent = targetEntity ? this._optimisticVolume[targetEntity] : undefined;
        const vol = resolveVolumeState(this.hass, this._config?.volume_entity, this._config?.entity, optPercent);
        const isMuted = vol.isMuted;
        
        let volumePercent: number;
        if (this._isVolumeDragging && this._dragVolumePercent !== null) {
            volumePercent = this._dragVolumePercent;
        } else if (targetEntity && this._optimisticVolume[targetEntity] !== undefined) {
            volumePercent = this._optimisticVolume[targetEntity];
        } else {
            volumePercent = vol.volumePercent;
        }

        const showStepButtons = this._config?.show_volume_step_buttons !== false;
        const stepPct = (typeof this._config?.volume_step === 'number' && this._config.volume_step > 0) ? this._config.volume_step : 5;

        const muteIcon = isMuted ? 'mdi:volume-mute' : (volumePercent === 0 ? 'mdi:volume-off' : (volumePercent < 50 ? 'mdi:volume-medium' : 'mdi:volume-high'));

        return html`
            <div class="volume-capsule ${!showStepButtons ? 'no-step-buttons' : ''}">
                <ha-icon-button
                    class="volume-btn mute-btn ${isMuted ? 'muted' : ''}"
                    .label=${isMuted ? 'Unmute' : 'Mute'}
                    title=${isMuted ? 'Unmute' : 'Mute'}
                    @click=${this._handleToggleMute}
                >
                    <ha-icon icon="${muteIcon}"></ha-icon>
                </ha-icon-button>

                <div
                    class="volume-slider-track ${this._isVolumeDragging ? 'dragging' : ''}"
                    @pointerdown=${this._startVolumeDrag}
                    @pointermove=${this._handleVolumeDrag}
                    @pointerup=${this._endVolumeDrag}
                    @pointercancel=${this._cancelVolumeDrag}
                >
                    <div
                        class="volume-slider-fill"
                        style="width: ${volumePercent}%; background: ${this._dominantColor}; transition: ${this._isVolumeDragging ? 'none' : 'width 200ms cubic-bezier(0.34, 1.28, 0.64, 1)'};"
                    ></div>
                    <div
                        class="volume-slider-thumb"
                        style="left: ${volumePercent}%; background: ${this._dominantColor}; transition: ${this._isVolumeDragging ? 'transform 0.1s ease' : 'left 200ms cubic-bezier(0.34, 1.28, 0.64, 1), transform 0.1s ease'};"
                    ></div>
                </div>

                <span class="volume-pct">${volumePercent}%</span>

                ${showStepButtons ? html`
                    <ha-icon-button
                        class="volume-btn volume-step-btn"
                        .label=${`Decrease volume by ${stepPct}%`}
                        title=${`-${stepPct}%`}
                        @click=${() => this._handleVolumeStep(-stepPct)}
                    >
                        <ha-icon icon="mdi:minus"></ha-icon>
                    </ha-icon-button>
                    <ha-icon-button
                        class="volume-btn volume-step-btn"
                        .label=${`Increase volume by ${stepPct}%`}
                        title=${`+${stepPct}%`}
                        @click=${() => this._handleVolumeStep(stepPct)}
                    >
                        <ha-icon icon="mdi:plus"></ha-icon>
                    </ha-icon-button>
                ` : nothing}
            </div>
        `;
    }

    private _getDragPercent(e: PointerEvent): number {
        const container = e.currentTarget as HTMLElement;
        const rect = container.getBoundingClientRect();
        if (rect.width <= 0) return 0;
        const x = e.clientX - rect.left;
        return Math.max(0, Math.min(100, (x / rect.width) * 100));
    }

    private _startDrag(e: PointerEvent): void {
        const entityId = this._config.entity;
        const stateObj = this.hass?.states[entityId];
        if (!stateObj || !this._supportsRemote(stateObj)) return;

        const container = e.currentTarget as HTMLElement;
        container.setPointerCapture(e.pointerId);
        this._isDragging = true;
        this._dragPercentage = this._getDragPercent(e);
        this._haptic('light'); // Slight feedback on grab
    }

    private _handleDrag(e: PointerEvent): void {
        if (!this._isDragging) return;
        this._dragPercentage = this._getDragPercent(e);
    }

    private _cancelDrag(e: PointerEvent): void {
        if (!this._isDragging) return;
        const container = e.currentTarget as HTMLElement;
        if (container?.releasePointerCapture) {
            try {
                container.releasePointerCapture(e.pointerId);
            } catch {
                // Ignore if pointer capture already released
            }
        }
        this._isDragging = false;
        this.requestUpdate();
    }

    private _getDurationSeconds(stateObj: HassEntity): number {
        const attributes = stateObj.attributes as unknown as NowPlayingSensorData;
        if (attributes.duration_ticks && attributes.duration_ticks > 0) {
            return attributes.duration_ticks / 10000000;
        }
        const mediaDuration = (stateObj.attributes as any).media_duration;
        if (typeof mediaDuration === 'number' && mediaDuration > 0) {
            return mediaDuration;
        }
        if (attributes.runtime_minutes && attributes.runtime_minutes > 0) {
            return attributes.runtime_minutes * 60;
        }
        return 0;
    }

    private _getCurrentPositionSeconds(stateObj: HassEntity): number {
        if (this._optimisticPaused === true && this._optimisticPausedPosition !== null) {
            return this._optimisticPausedPosition;
        }

        const attributes = stateObj.attributes as unknown as NowPlayingSensorData;
        const durationSeconds = this._getDurationSeconds(stateObj);

        // 1. Determine base position
        let basePosition = 0;
        let updatedAt: string | undefined;

        const mediaPosition = (stateObj.attributes as any).media_position;
        if (typeof mediaPosition === 'number') {
            basePosition = mediaPosition;
            updatedAt = (stateObj.attributes as any).media_position_updated_at || stateObj.last_updated;
        } else if (typeof attributes.position_ticks === 'number') {
            basePosition = attributes.position_ticks / 10000000;
            updatedAt = stateObj.last_updated;
        } else if (typeof attributes.progress_percent === 'number' && durationSeconds > 0) {
            basePosition = (attributes.progress_percent / 100) * durationSeconds;
            updatedAt = stateObj.last_updated;
        }

        // 2. Extrapolate if playing (freeze immediately when optimistically paused)
        const isMediaPlayer = stateObj.entity_id.startsWith('media_player.');
        const isPlaying = this._optimisticPaused === true
            ? false
            : (isMediaPlayer
                ? stateObj.state === 'playing'
                : (!attributes.is_paused && !!attributes.item_id));

        if (isPlaying && updatedAt) {
            const updatedAtMs = new Date(updatedAt).getTime();
            if (!isNaN(updatedAtMs)) {
                const elapsedSeconds = Math.max(0, (Date.now() - updatedAtMs) / 1000);
                const extrapolated = basePosition + elapsedSeconds;
                return durationSeconds > 0 ? Math.min(durationSeconds, Math.max(0, extrapolated)) : Math.max(0, extrapolated);
            }
        }

        return durationSeconds > 0 ? Math.min(durationSeconds, Math.max(0, basePosition)) : Math.max(0, basePosition);
    }

    private async _endDrag(e: PointerEvent): Promise<void> {
        if (!this._isDragging) return;
        const container = e.currentTarget as HTMLElement;
        if (container?.releasePointerCapture) {
            try {
                container.releasePointerCapture(e.pointerId);
            } catch {
                // Ignore if pointer capture already released
            }
        }
        this._isDragging = false;

        const finalPercent = this._getDragPercent(e);

        // Hold the seeked position optimistically until server catches up
        this._setOptimisticSeek(finalPercent);

        const entityId = this._config.entity;
        const stateObj = this.hass.states[entityId];
        if (!stateObj) return;

        const durationSeconds = this._getDurationSeconds(stateObj);
        if (durationSeconds <= 0) return;

        const attributes = stateObj.attributes as unknown as NowPlayingSensorData;
        const sessionId = attributes.session_id;

        if (entityId.startsWith('media_player.')) {
            const seekSeconds = Math.round(durationSeconds * (finalPercent / 100));
            await this.hass.callService('media_player', 'media_seek', {
                entity_id: entityId,
                seek_position: seekSeconds
            });
            return;
        }

        if (!sessionId) return;

        const seekTicks = Math.round(durationSeconds * 10000000 * (finalPercent / 100));

        await this.hass.callService('jellyha', 'session_seek', {
            entity_id: entityId,
            session_id: sessionId,
            position_ticks: seekTicks
        });
    }

    private _setOptimisticSeek(percent: number): void {
        if (this._optimisticSeekTimer) clearTimeout(this._optimisticSeekTimer);
        this._optimisticSeekPercent = percent;

        // Set seeking state with a grace timeout to prevent screensaver flash / premature snap-back
        // while clients (e.g. Moonfin, Chromecast) re-buffer HLS segments
        this._isSeeking = true;
        if (this._seekingTimer) clearTimeout(this._seekingTimer);
        this._seekingTimer = setTimeout(() => {
            this._isSeeking = false;
            this.requestUpdate();
        }, 3000);

        this.requestUpdate();
        this._optimisticSeekTimer = setTimeout(() => {
            this._optimisticSeekPercent = null;
            this.requestUpdate();
        }, 6500);
    }

    private _clearOptimisticSeek(): void {
        if (this._optimisticSeekTimer) {
            clearTimeout(this._optimisticSeekTimer);
            this._optimisticSeekTimer = undefined;
        }
        if (this._seekingTimer) {
            clearTimeout(this._seekingTimer);
            this._seekingTimer = undefined;
        }
        this._optimisticSeekPercent = null;
        this._isSeeking = false;
    }

    private _setOptimisticPaused(paused: boolean, frozenPosition: number | null = null): void {
        if (this._optimisticPausedTimer) clearTimeout(this._optimisticPausedTimer);
        this._optimisticPaused = paused;
        this._optimisticPausedPosition = paused ? frozenPosition : null;
        this._optimisticPausedTimer = setTimeout(() => {
            this._optimisticPaused = null;
            this._optimisticPausedPosition = null;
            this._optimisticPausedTimer = undefined;
        }, 4000);
    }

    private _clearOptimisticPaused(): void {
        if (this._optimisticPausedTimer) {
            clearTimeout(this._optimisticPausedTimer);
            this._optimisticPausedTimer = undefined;
        }
        this._optimisticPaused = null;
        this._optimisticPausedPosition = null;
    }

    private async _handleSeekRelative(seconds: number): Promise<void> {
        this._haptic('light');
        const entityId = this._config.entity;
        const stateObj = this.hass.states[entityId];
        if (!stateObj || !this._supportsRemote(stateObj)) return;

        const durationSeconds = this._getDurationSeconds(stateObj);
        const currentPositionSeconds = this._getCurrentPositionSeconds(stateObj);
        const newPositionSeconds = Math.max(
            0,
            durationSeconds > 0
                ? Math.min(durationSeconds, currentPositionSeconds + seconds)
                : currentPositionSeconds + seconds
        );

        if (durationSeconds > 0) {
            this._setOptimisticSeek((newPositionSeconds / durationSeconds) * 100);
        }

        if (entityId.startsWith('media_player.')) {
            await this.hass.callService('media_player', 'media_seek', {
                entity_id: entityId,
                seek_position: Math.round(newPositionSeconds)
            });
            return;
        }

        const attributes = stateObj.attributes as unknown as NowPlayingSensorData;
        const sessionId = attributes.session_id;
        if (!sessionId) return;

        await this.hass.callService('jellyha', 'session_seek', {
            entity_id: entityId,
            session_id: sessionId,
            position_ticks: Math.round(newPositionSeconds * 10000000)
        });
    }

    private async _handlePosterRewind(): Promise<void> {
        const entityId = this._config.entity;
        const stateObj = this.hass.states[entityId];
        if (!stateObj || !this._supportsRemote(stateObj)) return;

        // Visual feedback
        this._rewindActive = true;
        setTimeout(() => {
            this._rewindActive = false;
        }, 1000);

        // Haptic feedback
        this._haptic('selection');

        // Rewind 20 seconds
        await this._handleSeekRelative(-20);
    }

    private _startLongPress(): void {
        const start = Date.now();
        const duration = 800; // ms to hold before stopping

        // Haptic feedback on initial press
        this._haptic('selection');

        const animate = () => {
            const elapsed = Date.now() - start;
            this._longPressProgress = Math.min(elapsed / duration, 1);

            if (this._longPressProgress >= 1) {
                this._longPressConsumed = true;
                this._handleControl('Stop');
                // Haptic feedback for action trigger
                this._haptic('success');
                // Mobile haptic vibration fallback
                if (navigator.vibrate) navigator.vibrate(50);
                // Trigger stop pulse animation
                this._stopPulse = true;
                setTimeout(() => { this._stopPulse = false; }, 600);
                this._endLongPress();
                return;
            }
            this._longPressRaf = requestAnimationFrame(animate);
        };

        this._longPressRaf = requestAnimationFrame(animate);
    }

    private _endLongPress(): void {
        if (this._longPressRaf) {
            cancelAnimationFrame(this._longPressRaf);
            this._longPressRaf = null;
        }
        this._longPressProgress = 0;
    }

    private _extractDominantColor(imgUrl: string): void {
        const cached = extractDominantColor(imgUrl, (color) => {
            this._dominantColor = color;
        });
        if (cached) {
            this._dominantColor = cached;
        }
    }

    public connectedCallback(): void {
        super.connectedCallback();
        this._resizeObserver = new ResizeObserver(() => {
            this._checkLayout();
        });
        this._resizeObserver.observe(this);
        this._startProgressTimer();

        this._visibilityHandler = () => {
            if (document.hidden) {
                this._stopIdleTimer();
            } else {
                if (this._config?.idle_backdrop_cycle && this._idleItems.length > 1) {
                    this._startIdleTimer();
                }
            }
        };
        document.addEventListener('visibilitychange', this._visibilityHandler);

        if (this._config?.idle_backdrop_cycle) {
            if (this._idleItems.length > 1 && !this._idleTimer) {
                this._startIdleTimer();
            } else if (this._idleItems.length === 0 && !this._fetchingIdleItems && this.hass) {
                this._fetchIdleLibraryItems();
            }
        }
    }

    public disconnectedCallback(): void {
        super.disconnectedCallback();
        if (this._resizeObserver) {
            this._resizeObserver.disconnect();
        }
        if (this._layoutCheckRaf) {
            cancelAnimationFrame(this._layoutCheckRaf);
            this._layoutCheckRaf = null;
        }
        this._stopProgressTimer();
        this._endLongPress();
        this._stopIdleTimer();
        if (this._detailsModal && this._detailsModal.isConnected) {
            this._detailsModal.remove();
            this._detailsModal = null;
        }
        if (this._seekingTimer) {
            clearTimeout(this._seekingTimer);
            this._seekingTimer = undefined;
        }
        if (this._optimisticSeekTimer) {
            clearTimeout(this._optimisticSeekTimer);
            this._optimisticSeekTimer = undefined;
        }
        if (this._optimisticPausedTimer) {
            clearTimeout(this._optimisticPausedTimer);
            this._optimisticPausedTimer = undefined;
        }
        for (const entityId of Object.keys(this._optimisticVolumeTimers)) {
            clearTimeout(this._optimisticVolumeTimers[entityId]);
        }
        this._optimisticVolumeTimers = {};
        this._optimisticBaseVolume = {};
        if (this._visibilityHandler) {
            document.removeEventListener('visibilitychange', this._visibilityHandler);
            this._visibilityHandler = undefined;
        }
    }

    private _startProgressTimer(): void {
        this._stopProgressTimer();
        this._progressTimer = window.setInterval(() => {
            if (!this.isConnected || !this.hass || !this._config?.entity) return;
            const stateObj = this.hass.states[this._config.entity];
            if (!stateObj) return;
            const isMediaPlayer = this._config.entity.startsWith('media_player.');
            const isPlaying = isMediaPlayer
                ? stateObj.state === 'playing'
                : (!stateObj.attributes?.is_paused && !!stateObj.attributes?.item_id);
            if (isPlaying && !this._isDragging && this._optimisticPaused !== true) {
                this.requestUpdate();
            }
        }, 1000);
    }

    private _stopProgressTimer(): void {
        if (this._progressTimer) {
            clearInterval(this._progressTimer);
            this._progressTimer = undefined;
        }
    }

    protected updated(changedProps: PropertyValues): void {
        super.updated(changedProps);
        this._checkLayout();
        if (changedProps.has('hass')) {
            // Release optimistic pause/play as soon as server state confirms it
            if (this._optimisticPaused !== null && this._config?.entity) {
                const st = this.hass?.states[this._config.entity];
                if (st) {
                    const isMP = this._config.entity.startsWith('media_player.');
                    const serverPaused = isMP ? st.state === 'paused' : Boolean((st.attributes as any).is_paused);
                    if (serverPaused === this._optimisticPaused) {
                        this._clearOptimisticPaused();
                    }
                }
            }
            // Release optimistic seek as soon as server position catches up near the dropped mark
            if (this._optimisticSeekPercent !== null && !this._isDragging && this._config?.entity) {
                const st = this.hass?.states[this._config.entity];
                if (st) {
                    const dur = this._getDurationSeconds(st);
                    if (dur > 0) {
                        const serverPos = this._getCurrentPositionSeconds(st);
                        const serverPct = Math.min(100, Math.max(0, (serverPos / dur) * 100));
                        if (Math.abs(serverPct - this._optimisticSeekPercent) <= 2.5) {
                            this._clearOptimisticSeek();
                        }
                    }
                }
            }
            const targetEntity = this._config?.volume_entity || this._config?.entity;
            if (targetEntity && this._optimisticVolume[targetEntity] !== undefined && !this._isVolumeDragging) {
                const oldHass = changedProps.get('hass') as HomeAssistant | undefined;
                const oldLevel = oldHass?.states[targetEntity]?.attributes?.volume_level;
                const newLevel = this.hass?.states[targetEntity]?.attributes?.volume_level;
                if (newLevel !== undefined && newLevel !== null && typeof newLevel === 'number') {
                    const newPct = Math.round(newLevel * 100);
                    const basePct = this._optimisticBaseVolume[targetEntity];
                    const targetPct = this._optimisticVolume[targetEntity];
                    if (newPct === targetPct || (basePct !== undefined && newPct !== basePct) || (oldLevel !== undefined && newLevel !== oldLevel)) {
                        this._clearOptimisticVolume(targetEntity);
                    }
                }
            }
            if (this._config?.idle_backdrop_cycle) {
                if (this._idleItems.length === 0 && !this._fetchingIdleItems) {
                    this._fetchIdleLibraryItems();
                } else if (this._config.idle_content_source === 'latest_movie' || this._config.idle_content_source === 'latest_episode' || this._config.idle_content_source === 'latest_both') {
                    // Check if latest sensor changed
                    const movieSensor = (this._config.idle_content_source === 'latest_movie' || this._config.idle_content_source === 'latest_both') ? this._getItemFromLatestSensor('movie') : null;
                    const epSensor = (this._config.idle_content_source === 'latest_episode' || this._config.idle_content_source === 'latest_both') ? this._getItemFromLatestSensor('episode') : null;
                    const currentIds = this._idleItems.map(i => i.id).join(',');
                    const newIds = [movieSensor?.id, epSensor?.id].filter(Boolean).join(',');
                    if (newIds && newIds !== currentIds && !this._fetchingIdleItems) {
                        this._fetchIdleLibraryItems();
                    }
                }
            }
        }
        if (changedProps.has('_config')) {
            this._checkLayout();
            const oldConfig = changedProps.get('_config') as JellyHANowPlayingCardConfig | undefined;
            if (!this._config?.idle_backdrop_cycle) {
                this._stopIdleTimer();
            } else {
                const modeChanged = !oldConfig || oldConfig.idle_display_mode !== this._config.idle_display_mode;
                const filterChanged = !oldConfig || oldConfig.idle_media_type !== this._config.idle_media_type;
                const sourceChanged = !oldConfig || oldConfig.idle_content_source !== this._config.idle_content_source;
                const limitChanged = !oldConfig || oldConfig.idle_recent_limit !== this._config.idle_recent_limit;
                if (modeChanged || filterChanged || sourceChanged || limitChanged || this._idleItems.length === 0) {
                    this._idleItems = [];
                    this._stopIdleTimer();
                    this._fetchIdleLibraryItems();
                } else if (oldConfig?.idle_cycle_interval !== this._config.idle_cycle_interval || !this._idleTimer) {
                    this._startIdleTimer();
                }
            }
        }
    }

    private _checkLayout(): void {
        if (this._layoutCheckRaf) {
            cancelAnimationFrame(this._layoutCheckRaf);
        }
        this._layoutCheckRaf = requestAnimationFrame(() => {
            this._layoutCheckRaf = null;
            this._doLayoutCheck();
        });
    }

    private _doLayoutCheck(): void {
        const cardRect = this.getBoundingClientRect();
        const haCard = this.shadowRoot?.querySelector('ha-card');
        if (!haCard || cardRect.height === 0) return;

        // If card is in empty or error state, clear layout classes and exit immediately
        if (haCard.classList.contains('empty-state') || haCard.classList.contains('error-state')) {
            haCard.classList.remove('compact-height', 'micro-height', 'tall-narrow', 'very-tall-narrow', 'compact-width');
            return;
        }

        const h = cardRect.height;
        const w = cardRect.width;

        // Hysteresis to prevent threshold oscillation
        const isCompact = haCard.classList.contains('compact-height') ? h <= 215 : h <= 205;
        haCard.classList.toggle('compact-height', isCompact);

        const isMicro = haCard.classList.contains('micro-height') ? h <= 135 : h <= 125;
        haCard.classList.toggle('micro-height', isMicro);

        const isTallNarrow = haCard.classList.contains('tall-narrow')
            ? (h >= 235 && w <= 405)
            : (h >= 245 && w <= 395);
        haCard.classList.toggle('tall-narrow', isTallNarrow);

        const isVeryTallNarrow = haCard.classList.contains('very-tall-narrow')
            ? (h >= 295 && w <= 455)
            : (h >= 305 && w <= 445);
        haCard.classList.toggle('very-tall-narrow', isVeryTallNarrow);

        const isNarrow = haCard.classList.contains('compact-width') ? w <= 310 : w <= 300;
        haCard.classList.toggle('compact-width', isNarrow);

        const titleRowEl = (this.shadowRoot?.querySelector('.title-row') || this.shadowRoot?.querySelector('.title')) as HTMLElement;
        const infoMiddleEl = (this.shadowRoot?.querySelector('.info-middle') || this.shadowRoot?.querySelector('.info-top')) as HTMLElement;
        const bottomEl = this.shadowRoot?.querySelector('.info-bottom') as HTMLElement;
        const infoContainerEl = this.shadowRoot?.querySelector('.info-container') as HTMLElement;

        if (!bottomEl) return;

        const bottomRect = bottomEl.getBoundingClientRect();
        const titleRect = titleRowEl ? titleRowEl.getBoundingClientRect() : null;
        const infoRect = infoContainerEl ? infoContainerEl.getBoundingClientRect() : null;

        // Space available for middle metadata between title-row and controls
        const titleBottom = titleRect ? titleRect.bottom : (infoRect ? infoRect.top + 32 : cardRect.top + 32);
        const rawMiddle = bottomRect.top - titleBottom;
        // If bottom section itself is pushed down past the card bottom boundary, clamp middle space immediately
        const overflowPastCard = bottomRect.bottom - (cardRect.bottom - 2);
        const availableMiddleHeight = overflowPastCard > 0 ? Math.max(0, rawMiddle - overflowPastCard) : rawMiddle;

        const stateObj = this._config?.entity ? this.hass?.states[this._config.entity] : null;
        const attrs = stateObj?.attributes as any;
        const itemId = stateObj ? this._extractItemId(stateObj) : null;
        const cachedItem = itemId ? this._resolvedMetadata[itemId] : null;

        const showSubtitle = this._config?.show_subtitle !== false;
        const seriesTitle = attrs?.series_title || attrs?.media_series_title || cachedItem?.series_name || '';
        const subtitle = showSubtitle ? (attrs?.artist_name || attrs?.media_artist || seriesTitle || cachedItem?.artist_name || '') : '';
        const hasSubtitle = !!subtitle;

        const badgeStyle = this._config?.badge_style || this._config?.media_type_badge_style || 'poster';
        const showBadge = this._config?.show_media_type_badge !== false && badgeStyle !== 'none';
        const isInlineBadge = showBadge && badgeStyle === 'inline';

        const yearStr = this._config?.show_year !== false ? (attrs?.release_year || attrs?.year || cachedItem?.year) : '';
        const rawMinutes = attrs?.runtime_minutes || (cachedItem?.runtime_minutes || 0);
        const runtimeFormatted = rawMinutes > 0 ? formatRuntime(rawMinutes) : '';
        const runtimeStr = (this._config?.show_runtime !== false && isInlineBadge && runtimeFormatted) ? runtimeFormatted : '';
        const rawRating = attrs?.community_rating ?? cachedItem?.community_rating ?? cachedItem?.rating;
        const numRating = Number(rawRating);
        const communityRating = (!isNaN(numRating) && numRating > 0) ? numRating.toFixed(1) : (rawRating ? String(rawRating) : '');
        const ratingStr = (this._config?.show_ratings !== false && isInlineBadge && communityRating) ? communityRating : '';
        const effectiveGenres = (attrs?.genres && attrs.genres.length > 0) ? attrs.genres : (cachedItem?.genres || []);
        const genres = (this._config?.show_genres !== false && effectiveGenres?.length) ? effectiveGenres.slice(0, 3) : [];
        const hasGenres = genres.length > 0;
        const hasBaseMeta = isInlineBadge || !!yearStr || !!runtimeStr || !!ratingStr;

        // Metadata heights (compact-height reduces vertical margins to fit standard 3-row cards):
        const hSubtitle = hasSubtitle ? (isCompact ? 20 : 22) : 0;
        const lineMetaHeight = isCompact ? 26 : 29;
        const wrappedLineHeight = isCompact ? 25 : 27;
        const hBaseMeta = hasBaseMeta ? lineMetaHeight : 0;

        // Estimate width of metadata row to detect whether genres wrap onto an additional line
        const availableWidth = Math.max(
            120,
            infoRect && infoRect.width > 0 ? infoRect.width : (bottomRect.width > 0 ? bottomRect.width : cardRect.width - 140)
        );
        let metaWidth = 0;
        if (isInlineBadge) metaWidth += 60;
        if (yearStr) metaWidth += (metaWidth > 0 ? 18 : 0) + 36;
        if (runtimeStr) metaWidth += (metaWidth > 0 ? 18 : 0) + 48;
        if (ratingStr) metaWidth += (metaWidth > 0 ? 18 : 0) + 48;

        let hGenres = 0;
        if (hasGenres) {
            let currentLineWidth = metaWidth;
            let genreLines = hasBaseMeta ? 0 : 1;
            for (let i = 0; i < genres.length; i++) {
                const pillWidth = Math.max(36, String(genres[i]).length * 7.2 + 16);
                const gapBefore = currentLineWidth > 0 ? (i === 0 && hasBaseMeta ? 18 : 8) : 0;
                if (currentLineWidth > 0 && currentLineWidth + gapBefore + pillWidth > availableWidth) {
                    genreLines++;
                    currentLineWidth = pillWidth;
                } else {
                    currentLineWidth += gapBefore + pillWidth;
                }
            }
            if (hasBaseMeta) {
                hGenres = genreLines * wrappedLineHeight;
            } else {
                hGenres = lineMetaHeight + Math.max(0, genreLines - 1) * wrappedLineHeight;
            }
        }

        // Client line: font-size 0.8rem, margin-top 7px (22px) or 3px in compact mode (18px)
        const effectiveUser = attrs?.user_name || (this.hass as any)?.user?.name || '';
        const userName = (this._config?.show_user !== false) ? effectiveUser : '';
        const effectiveClient = attrs?.client || (stateObj?.attributes as any)?.app_name || (stateObj?.attributes as any)?.friendly_name || '';
        const clientInfo = (this._config?.show_client !== false) ? effectiveClient : '';
        const deviceInfo = (this._config?.show_device_name === true) ? (attrs?.device_name || '') : '';
        const sourceInfo = [...new Set([deviceInfo, clientInfo].filter(Boolean))].join(' · ');
        const hasClient = !!(userName || sourceInfo);
        const clientHeight = hasClient ? (isCompact ? 18 : 22) : 0;

        // Cumulative middle heights:
        // Level 4: Title only (0px in middle)
        const hMid4 = 0;
        // Level 3: Title + Subtitle
        const hMid3 = hSubtitle;
        // Level 2: Title + Subtitle + Base Meta (no genres, no client line)
        const hMid2 = hMid3 + hBaseMeta;
        // Level 1: Title + Subtitle + Base Meta + Genres (no client line)
        const hMid1 = hMid2 + hGenres;
        // Level 0: Title + Subtitle + Base Meta + Genres + Client
        const hMid0 = hMid1 + clientHeight;

        // Space available for middle section. If all items are currently rendered in auto-height mode
        // without overflowing .info-middle or pushing .info-bottom past the card, preserve state 0.
        const domFitsAtZero =
            this._overflowState === 0 &&
            overflowPastCard <= 0 &&
            infoMiddleEl &&
            infoMiddleEl.clientHeight > 0 &&
            infoMiddleEl.scrollHeight <= infoMiddleEl.clientHeight + 1;
        const SAFE_MID = domFitsAtZero ? Math.max(availableMiddleHeight, hMid0) : (availableMiddleHeight - 2);

        // Choose state with 4px hysteresis headroom when stepping down to a less restrictive state
        const cur = this._overflowState;
        let newState = 4;
        if (hMid0 + (cur > 0 ? 4 : 0) <= SAFE_MID) {
            newState = 0;
        } else if (hMid1 + (cur > 1 ? 4 : 0) <= SAFE_MID) {
            newState = 1;
        } else if (hMid2 + (cur > 2 ? 4 : 0) <= SAFE_MID) {
            newState = 2;
        } else if (hMid3 + (cur > 3 ? 4 : 0) <= SAFE_MID) {
            newState = 3;
        } else {
            newState = 4;
        }

        if (this._overflowState !== newState) {
            this._overflowState = newState;
        }
    }

    private _formatSeconds(sec: number): string {
        const negative = sec < 0;
        const totalSeconds = Math.floor(Math.abs(sec));
        const hours = Math.floor(totalSeconds / 3600);
        const minutes = Math.floor((totalSeconds % 3600) / 60);
        const seconds = totalSeconds % 60;
        const sign = negative ? '-' : '';
        if (hours > 0) {
            return `${sign}${hours}:${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`;
        }
        return `${sign}${minutes}:${String(seconds).padStart(2, '0')}`;
    }

    private _formatTicks(ticks: number): string {
        return this._formatSeconds(ticks / 10000000);
    }

    static styles = css`
        :host {
            display: block;
            height: 100%;
            width: 100%;
            background: none !important;
            position: relative;
            z-index: 2;
        }
        ha-card {
            height: 100%;
            min-height: 0;
            overflow: hidden;
            position: relative;
            background: var(--ha-card-background, var(--card-background-color, #fff));
            border-radius: var(--ha-card-border-radius, 12px);
            box-shadow: var(--ha-card-box-shadow, none);
            border: var(--ha-card-border, 1px solid var(--ha-card-border-color, var(--divider-color, #e0e0e0)));
            transition: background 0.3s ease-out, border-color 0.3s ease-out, box-shadow 0.3s ease-out;
            container-type: inline-size;
            container-name: now-playing;
            display: flex;
            flex-direction: column;
            box-sizing: border-box;
            padding: 0;
            width: 100%;
            margin: 0;
        }

        .jellyha-now-playing.has-background {
            background: transparent;
            color: white;
        }
        .jellyha-now-playing.has-background .meta-line,
        .jellyha-now-playing.has-background .client-line,
        .jellyha-now-playing.has-background .time-elapsed,
        .jellyha-now-playing.has-background .time-remaining,
        .jellyha-now-playing.has-background .card-header,
        .jellyha-now-playing.has-background ha-icon-button:not(.music-subtle-btn) {
            color: #fff !important;
            text-shadow: 0 1px 4px rgba(0,0,0,0.5);
        }
        .jellyha-now-playing.has-background .title,
        .jellyha-now-playing.has-background .subtitle {
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.75);
        }
        .jellyha-now-playing.has-background .poster-badge {
            box-shadow: 0 2px 4px rgba(0,0,0,0.3);
        }
        .jellyha-now-playing.has-background .playback-controls ha-icon-button {
            background: rgba(255, 255, 255, 0.15);
        }
        .jellyha-now-playing.has-background .playback-controls ha-icon-button:hover {
            background: rgba(255, 255, 255, 0.25);
        }
        .jellyha-now-playing.has-background .card-content {
            padding: 18px 20px 14px !important;
        }
        .card-background {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background-size: cover;
            background-position: center;
            filter: blur(5px) brightness(0.72);
            transform: scale(1.02);
            z-index: 0;
            transition: background-image 0.5s ease-in-out;
        }
        .card-overlay {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: linear-gradient(to bottom, rgba(0, 0, 0, 0.22) 0%, rgba(0, 0, 0, 0.52) 100%);
            z-index: 1;
        }
        .card-content {
            position: relative;
            z-index: 2;
            padding: 20px !important;
            display: flex;
            flex-direction: column;
            gap: 16px;
            height: 100%;
            box-sizing: border-box;
            overflow: visible;
        }
        .card-header {
            font-size: 1.25rem;
            font-weight: 500;
            color: var(--primary-text-color);
            line-height: 1.2;
            flex: 0 0 auto;
        }
        .main-container {
            display: flex;
            gap: 20px;
            align-items: stretch;
            flex: 1;
            min-height: 0;
            overflow: visible;
        }

        /* --- Poster with overlay badges --- */
        .poster-container {
            flex: 0 0 auto;
            height: 100%;
            aspect-ratio: 2 / 3;
            max-height: 100%;
            border-radius: 8px;
            overflow: hidden;
            box-shadow: 0 8px 16px rgba(0,0,0,0.4);
            transition: transform 0.2s ease-in-out;
            position: relative;
            cursor: pointer;
        }
        .poster-container:hover {
            transform: scale(1.02);
        }
        .poster-container.no-rewind {
            cursor: default;
        }
        .poster-container.no-rewind:hover {
            transform: none;
        }
        .poster-container img {
            width: 100%;
            height: 100%;
            object-fit: cover;
        }

        /* Poster overlay badges — matches Library Card style */
        .poster-badge {
            position: absolute;
            border-radius: 4px;
            color: #fff;
            z-index: 5;
            pointer-events: none;
            white-space: nowrap;
            text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5);
        }
        .poster-badge-group {
            position: absolute;
            top: 6px;
            left: 6px;
            display: inline-flex;
            flex-wrap: wrap;
            gap: 4px;
            z-index: 5;
            pointer-events: none;
            max-width: calc(100% - 12px);
        }
        .poster-badge-group .poster-badge {
            position: static !important;
        }
        .media-type-badge {
            top: 6px;
            left: 6px;
            padding: 2px 8px 1px 8px;
            border-radius: 4px;
            font-size: 0.8rem;
            font-weight: 800;
            text-transform: uppercase;
            letter-spacing: 0.3px;
            background: var(--primary-color);
            box-shadow: 0 2px 4px rgba(0,0,0,0.3);
            text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5);
        }
        .media-type-badge.movie,
        .media-type-badge.latest-badge.movie {
            background-color: #AA5CC3;
            color: #ffffff;
            box-shadow: 0 2px 4px rgba(0, 0, 0, 0.3);
        }
        .media-type-badge.series,
        .media-type-badge.episode,
        .media-type-badge.tvshow,
        .media-type-badge.latest-badge.series,
        .media-type-badge.latest-badge.episode,
        .media-type-badge.latest-badge.tvshow {
            background-color: #F2A218;
            color: #ffffff;
            box-shadow: 0 2px 4px rgba(0, 0, 0, 0.3);
        }
        .media-type-badge.audio,
        .media-type-badge.latest-badge.audio {
            background-color: #10B981;
            color: #ffffff;
            box-shadow: 0 2px 4px rgba(0, 0, 0, 0.3);
        }
        .media-type-badge.idle-backdrop-top-badge {
            position: absolute !important;
            top: 14px;
            right: 16px;
            left: auto !important;
            bottom: auto !important;
            z-index: 5;
            margin: 0 !important;
            border-radius: 4px;
            font-size: 0.8rem;
            font-weight: 800;
            letter-spacing: 0.3px;
            text-transform: uppercase;
            padding: 2px 8px 1px 8px;
            box-shadow: 0 2px 4px rgba(0, 0, 0, 0.3);
            text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5) !important;
            pointer-events: none;
        }
        .media-type-badge.inline-badge {
            position: static !important;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            height: 22px;
            box-sizing: border-box;
            border-radius: 4px;
            font-size: 0.8rem;
            font-weight: 800;
            letter-spacing: 0.3px;
            text-transform: uppercase;
            padding: 1.5px 8px 0.5px 8px;
            line-height: 1;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.4);
            text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5) !important;
            pointer-events: none;
            flex-shrink: 0;
        }

        .rating-badge {
            bottom: 6px;
            right: 6px;
            position: absolute;
            z-index: 5;
        }
        .runtime-badge {
            bottom: 6px;
            left: 6px;
            position: absolute;
            z-index: 5;
        }

        /* Rewind overlay */
        .rewind-overlay {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: rgba(0, 0, 0, 0.4);
            display: flex;
            align-items: center;
            justify-content: center;
            z-index: 10;
            animation: fadeIn 0.2s ease-out;
        }
        .rewind-overlay span {
            color: rgba(255, 255, 255, 0.95);
            font-weight: 700;
            font-size: 0.8rem;
            line-height: 1;
            letter-spacing: 0.5px;
            background: rgba(255, 255, 255, 0.15);
            backdrop-filter: blur(4px);
            -webkit-backdrop-filter: blur(4px);
            padding: 7px 10px 5px;
            border-radius: 20px;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.2);
            white-space: nowrap;
        }
        @keyframes fadeIn {
            from { opacity: 0; }
            to { opacity: 1; }
        }
        @keyframes spin {
            from { transform: rotate(0deg); }
            to { transform: rotate(360deg); }
        }
        .playback-controls .spinning ha-icon {
            animation: spin 1s linear infinite;
        }

        /* --- Info container --- */
        .info-container {
            flex: 1;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            align-self: stretch;
            min-height: 0;
            min-width: 0;
            overflow: hidden;
            position: relative;
        }
        .title-row {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
            width: 100%;
            flex: 0 0 auto;
            position: relative;
            z-index: 10;
        }

        .title-row .title {
            flex: 1 1 auto;
            min-width: 0;
            margin: 0;
        }

        .header-actions {
            height: 26px;
            display: inline-flex;
            align-items: center;
            gap: 6px;
            flex-shrink: 0;
            margin: 0;
            position: relative;
            z-index: 10;
        }

        .title-row .header-actions {
            margin-left: auto;
        }

        .info-top,
        .info-middle {
            flex: 1 1 auto;
            min-height: 0;
            overflow: hidden;
            display: flex;
            flex-direction: column;
            margin-bottom: 0;
            padding-bottom: 2px;
        }
        .header {
            margin-bottom: 0px;
            flex-shrink: 0;
            min-height: 0;
        }

        .media-type-badge.header-badge {
            position: static !important;
            flex-shrink: 0;
            margin-top: 6px;
            border-radius: 4px;
            font-size: 0.8rem;
            letter-spacing: 0.3px;
            padding: 2px 8px 1px 8px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.3);
            text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5) !important;
            pointer-events: none;
            align-self: flex-start;
        }

        /* 4-line text structure */
        .title {
            font-size: 1.3rem;
            font-weight: 700;
            line-height: 1.2;
            color: var(--card-dominant-color, var(--primary-text-color));
            margin-top: 2px;
            margin-bottom: 2px;
            overflow: hidden;
        }
        .subtitle {
            font-size: 1.05rem;
            color: var(--card-dominant-color, var(--secondary-text-color));
            font-weight: 400;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            margin-bottom: 6px;
        }
        .meta-line {
            display: flex;
            align-items: center;
            flex-wrap: wrap;
            gap: 5px 8px;
            font-size: 0.85rem;
            color: var(--secondary-text-color);
            opacity: 0.85;
            margin-top: 4px;
            margin-bottom: 3px;
            line-height: 1.2;
        }
        .meta-year,
        .meta-runtime {
            font-size: 0.85rem;
            font-weight: 500;
        }
        .meta-dot {
            opacity: 0.45;
            font-size: 0.72rem;
            line-height: 1;
        }
        ha-card:not(.has-background) .idle-meta-row,
        ha-card:not(.has-background) .meta-line {
            color: var(--secondary-text-color);
            text-shadow: none;
        }
        ha-card:not(.has-background) .idle-meta-text,
        ha-card:not(.has-background) .meta-text {
            color: var(--secondary-text-color);
        }
        ha-card:not(.has-background) .idle-dot,
        ha-card:not(.has-background) .meta-dot {
            color: var(--secondary-text-color);
        }
        ha-card:not(.has-background) .idle-genre-pill,
        ha-card:not(.has-background) .genre-pill {
            background: rgba(var(--rgb-primary-text-color, 255, 255, 255), 0.08);
            border: 1px solid rgba(var(--rgb-primary-text-color, 255, 255, 255), 0.14);
            color: var(--secondary-text-color);
            text-shadow: none;
        }
        .genre-pill {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            height: 22px;
            box-sizing: border-box;
            background: rgba(var(--rgb-primary-text-color, 255, 255, 255), 0.08);
            border: 1px solid rgba(var(--rgb-primary-text-color, 255, 255, 255), 0.14);
            padding: 0 7px;
            border-radius: 4px;
            font-size: 0.80rem;
            color: var(--secondary-text-color);
            line-height: 1;
            font-weight: 500;
            white-space: nowrap;
        }
        .has-background .genre-pill {
            background: rgba(255, 255, 255, 0.12);
            border: 1px solid rgba(255, 255, 255, 0.18);
            color: rgba(255, 255, 255, 0.92);
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.6);
        }
        .client-line {
            font-size: 0.80rem;
            color: var(--secondary-text-color);
            opacity: 0.70;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            margin-top: 7px;
        }

        /* --- Info Bottom: Controls + Progress --- */
        .info-bottom {
            flex: 0 0 auto;
            width: 100%;
            margin-top: auto;
            z-index: 5;
        }

        /* Playback controls (centered) */
        .playback-controls {
            position: relative;
            display: flex;
            gap: 8px;
            align-items: center;
            justify-content: center;
            margin-bottom: 4px;
        }
        .playback-controls ha-icon-button:not(.music-subtle-btn) {
            --mdc-icon-button-size: 36px;
            --mdc-icon-size: 22px;
            color: var(--primary-text-color);
            background: rgba(var(--rgb-primary-text-color), 0.05);
            border-radius: 50%;
            transition: background 0.2s;
        }
        .playback-controls ha-icon-button:not(.music-subtle-btn):hover {
            background: rgba(var(--rgb-primary-text-color), 0.1);
        }
        .playback-controls ha-icon-button ha-icon {
            display: flex;
            align-items: center;
            justify-content: center;
        }

        /* Play/Pause button slightly larger */
        .play-pause-wrapper {
            position: relative;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .play-pause-btn {
            --mdc-icon-button-size: 44px !important;
            --mdc-icon-size: 30px !important;
        }

        /* Stop ring SVG */
        .stop-ring {
            position: absolute;
            top: 50%;
            left: 50%;
            width: 44px;
            height: 44px;
            transform: translate(-50%, -50%);
            pointer-events: none;
            z-index: 10;
        }

        /* Subtle music controls (shuffle/repeat) */
        .music-subtle-btn {
            --mdc-icon-button-size: 36px !important;
            --mdc-icon-size: 20px !important;
            opacity: 0.35;
            background: transparent !important;
            border-radius: 50%;
            transition: opacity 0.2s, color 0.2s;
        }
        .music-subtle-btn:hover {
            opacity: 0.7;
        }
        .music-subtle-btn.active {
            color: var(--card-dominant-color, var(--primary-color)) !important;
            opacity: 1 !important;
            background: transparent !important;
        }

        /* Stop confirmed pulse animation */
        .play-pause-wrapper.stop-pulse {
            animation: stopPulse 0.5s ease-out;
            border-radius: 50%;
        }
        @keyframes stopPulse {
            0% { transform: scale(1); box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.5); }
            50% { transform: scale(1.15); box-shadow: 0 0 0 12px rgba(239, 68, 68, 0); }
            100% { transform: scale(1); box-shadow: 0 0 0 0 rgba(239, 68, 68, 0); }
        }

        /* --- Header Actions & Uniform Power Button --- */
        .header-actions {
            height: 26px;
            display: inline-flex;
            align-items: center;
            gap: 6px;
            flex-shrink: 0;
            margin: 0;
        }
        .header-actions .media-type-badge.header-badge {
            margin-top: 0 !important;
            align-self: center !important;
        }
        .audio-track-selector {
            position: relative;
            display: inline-flex;
            align-items: center;
            height: 26px;
            min-width: 0;
            flex-shrink: 1;
            color-scheme: dark;
        }
        .audio-track-selector .audio-track-icon,
        .audio-track-selector .audio-track-chevron {
            position: absolute;
            z-index: 2;
            color: rgba(255, 255, 255, 0.9);
            pointer-events: none;
            --mdc-icon-size: 16px;
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.5);
        }
        .audio-track-selector .audio-track-icon {
            left: 7px;
        }
        .audio-track-selector .audio-track-chevron {
            right: 5px;
            --mdc-icon-size: 14px;
        }
        .audio-track-select {
            appearance: none;
            -webkit-appearance: none;
            height: 26px;
            box-sizing: border-box;
            min-width: 84px;
            max-width: 150px;
            padding: 0 22px 0 26px;
            border: 1px solid rgba(255, 255, 255, 0.16);
            border-radius: 999px;
            background: rgba(255, 255, 255, 0.12);
            backdrop-filter: blur(10px);
            -webkit-backdrop-filter: blur(10px);
            color: #ffffff;
            font: inherit;
            font-size: 0.74rem;
            font-weight: 600;
            line-height: 24px;
            cursor: pointer;
            outline: none;
            text-overflow: ellipsis;
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.45);
        }
        .audio-track-select:hover,
        .audio-track-select:focus-visible {
            background: rgba(255, 255, 255, 0.2);
            border-color: rgba(255, 255, 255, 0.32);
        }
        .audio-track-select:disabled {
            opacity: 0.6;
            cursor: wait;
        }
        .audio-track-select option {
            background: #202534;
            color: #ffffff;
        }
        ha-card.compact-width .audio-track-select {
            max-width: 105px;
        }
        .idle-backdrop-top-actions {
            position: absolute;
            top: 14px;
            right: 16px;
            z-index: 5;
            display: inline-flex;
            align-items: center;
            gap: 8px;
        }
        .idle-backdrop-top-actions .media-type-badge.idle-backdrop-top-badge {
            position: static !important;
            margin: 0 !important;
        }
        .empty-top-actions {
            position: absolute;
            top: 14px;
            right: 16px;
            z-index: 5;
            display: inline-flex;
            align-items: center;
            gap: 8px;
        }

        .roulette-btn-hit-area .roulette-btn {
            color: #f5d27a;
            border-color: rgba(245, 200, 92, 0.38);
        }

        .roulette-btn-hit-area:hover .roulette-btn {
            color: #ffe082;
            background: rgba(245, 200, 92, 0.2);
            border-color: rgba(245, 200, 92, 0.65);
            box-shadow: none;
        }

        .power-btn-hit-area {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            position: relative;
            width: 26px;
            height: 26px;
            flex-shrink: 0;
            cursor: pointer;
            outline: none;
            -webkit-tap-highlight-color: transparent;
            z-index: 10;
        }
        .power-btn-hit-area::before {
            content: '';
            position: absolute;
            top: -11px;
            right: -11px;
            bottom: -11px;
            left: -11px;
            border-radius: 14px;
            cursor: pointer;
            z-index: 1;
        }
        .power-btn-hit-area:hover .power-btn {
            background: rgba(255, 255, 255, 0.2) !important;
            border-color: rgba(255, 255, 255, 0.28) !important;
            box-shadow: 0 1px 4px rgba(0, 0, 0, 0.25) !important;
        }
        .power-btn-hit-area:active .power-btn {
            transform: scale(0.94) !important;
            transition: transform 0.08s ease;
        }
        .power-btn-hit-area:focus-visible .power-btn {
            outline: 2px solid var(--primary-color, #03a9f4) !important;
            outline-offset: 2px;
        }

        .power-btn {
            --mdc-icon-button-size: 26px !important;
            --mdc-icon-size: 16px !important;
            --mdc-ripple-color: transparent !important;
            --ha-ripple-color: transparent !important;
            --md-ripple-hover-color: transparent !important;
            --md-ripple-pressed-color: transparent !important;
            --md-ripple-focus-color: transparent !important;
            width: 26px !important;
            height: 26px !important;
            border-radius: 50% !important;
            overflow: hidden !important;
            background: rgba(255, 255, 255, 0.12) !important;
            border: 1px solid rgba(255, 255, 255, 0.16) !important;
            backdrop-filter: blur(8px);
            -webkit-backdrop-filter: blur(8px);
            box-shadow: 0 1px 4px rgba(0, 0, 0, 0.25);
            padding: 0 !important;
            margin: 0 !important;
            display: inline-flex !important;
            align-items: center !important;
            justify-content: center !important;
            cursor: pointer;
            outline: none !important;
            transition: background 0.15s ease, transform 0.08s ease, border-color 0.15s ease, box-shadow 0.15s ease;
            box-sizing: border-box !important;
            flex-shrink: 0;
            pointer-events: none;
            transform-origin: center center;
        }
        .power-btn ha-icon {
            --mdc-icon-size: 16px !important;
            width: 16px !important;
            height: 16px !important;
            display: flex !important;
            align-items: center !important;
            justify-content: center !important;
            margin: 0 !important;
            padding: 0 !important;
            line-height: 1 !important;
            transform-origin: center center;
        }
        .power-btn:hover {
            background: rgba(255, 255, 255, 0.2) !important;
            border-color: rgba(255, 255, 255, 0.28) !important;
            box-shadow: 0 1px 4px rgba(0, 0, 0, 0.25) !important;
            outline: none !important;
        }
        .power-btn:focus,
        .power-btn:focus-visible {
            outline: none !important;
            box-shadow: 0 1px 4px rgba(0, 0, 0, 0.25) !important;
        }
        ha-icon-button.power-btn::part(ripple) {
            display: none !important;
        }
        ha-icon-button.power-btn mwc-ripple,
        ha-icon-button.power-btn md-ripple {
            display: none !important;
        }
        ha-icon-button.power-btn::part(button) {
            padding: 0 !important;
            display: flex !important;
            align-items: center !important;
            justify-content: center !important;
            width: 100% !important;
            height: 100% !important;
        }
        .power-btn:active {
            transform: scale(0.94) !important;
            transition: transform 0.08s ease;
        }
        .power-btn.is-on,
        .jellyha-now-playing.has-background .power-btn.is-on {
            background: rgba(255, 255, 255, 0.75) !important;
            border: 1px solid rgba(255, 255, 255, 0.75) !important;
            color: #111111 !important;
            box-shadow: 0 1px 4px rgba(0, 0, 0, 0.25) !important;
        }
        .power-btn.is-on ha-icon {
            color: #111111 !important;
        }
        .power-btn-hit-area:hover .power-btn.is-on,
        .power-btn.is-on:hover {
            background: rgba(255, 255, 255, 0.88) !important;
            border-color: rgba(255, 255, 255, 0.88) !important;
            box-shadow: 0 1px 6px rgba(0, 0, 0, 0.35) !important;
            color: #000000 !important;
        }
        .power-btn-hit-area:hover .power-btn.is-on ha-icon,
        .power-btn.is-on:hover ha-icon {
            color: #000000 !important;
        }

        .power-btn.stateless-ready,
        .jellyha-now-playing.has-background .power-btn.stateless-ready {
            color: #ffffff !important;
        }
        .power-btn.stateless-ready ha-icon {
            color: #ffffff !important;
        }
        .power-btn.is-off,
        .jellyha-now-playing.has-background .power-btn.is-off {
            color: rgba(255, 255, 255, 0.45) !important;
        }
        .power-btn.is-off ha-icon {
            color: rgba(255, 255, 255, 0.45) !important;
        }
        .power-btn.activating {
            animation: powerTap 0.2s ease-out;
        }
        @keyframes powerTap {
            0% { transform: scale(0.94); }
            100% { transform: scale(1); }
        }

        /* --- Option 1 Capsule Volume Slider --- */
        .volume-capsule {
            height: 38px;
            box-sizing: border-box;
            display: flex;
            align-items: center;
            gap: 8px;
            padding: 0 8px;
            background: rgba(255, 255, 255, 0.15);
            border-radius: 9999px;
            backdrop-filter: blur(16px);
            -webkit-backdrop-filter: blur(16px);
            border: none;
            box-shadow: 0 4px 16px rgba(0, 0, 0, 0.28);
            margin-top: 4px;
            margin-bottom: 4px;
            width: 100%;
        }
        .volume-capsule.no-step-buttons {
            padding-right: 14px;
        }
        .volume-capsule.no-step-buttons .volume-pct {
            margin-right: 0;
        }
        .volume-btn {
            --mdc-icon-button-size: 28px !important;
            --mdc-icon-size: 18px !important;
            --mdc-ripple-color: transparent !important;
            --ha-icon-button-inactive-color: rgba(255, 255, 255, 0.85) !important;
            width: 28px !important;
            height: 28px !important;
            padding: 0 !important;
            margin: 0 !important;
            display: inline-flex !important;
            align-items: center;
            justify-content: center;
            border-radius: 50% !important;
            overflow: hidden !important;
            background: transparent !important;
            border: none !important;
            box-shadow: none !important;
            filter: none !important;
            text-shadow: none !important;
            cursor: pointer;
            transition: background 0.15s ease, color 0.15s ease, transform 0.1s ease;
            flex-shrink: 0;
            box-sizing: border-box;
        }
        .volume-btn:hover {
            background: rgba(255, 255, 255, 0.18) !important;
            color: #ffffff !important;
            box-shadow: none !important;
            filter: none !important;
            text-shadow: none !important;
        }
        .volume-btn:active {
            background: rgba(255, 255, 255, 0.28) !important;
            transform: scale(0.92) !important;
            box-shadow: none !important;
            filter: none !important;
        }
        ha-icon-button.volume-btn::part(ripple) {
            display: none !important;
        }
        ha-icon-button.volume-btn ha-icon {
            box-shadow: none !important;
            filter: none !important;
            text-shadow: none !important;
            background: transparent !important;
        }
        .mute-btn {
            color: #ffffff !important;
            --mdc-icon-size: 18px !important;
        }
        .mute-btn.muted,
        .mute-btn.muted ha-icon {
            color: #ef4444 !important;
        }
        .volume-step-btn,
        .jellyha-now-playing.has-background .volume-step-btn {
            --mdc-icon-button-size: 28px !important;
            --mdc-icon-size: 16px !important;
            width: 28px !important;
            height: 28px !important;
            color: rgba(255, 255, 255, 0.75) !important;
            border-radius: 50% !important;
            overflow: hidden !important;
        }
        .volume-step-btn ha-icon {
            color: rgba(255, 255, 255, 0.75) !important;
            background: transparent !important;
        }
        .volume-step-btn:hover,
        .volume-step-btn:hover ha-icon {
            color: #ffffff !important;
        }
        .volume-slider-track {
            flex: 1;
            height: 12px;
            background: rgba(255, 255, 255, 0.20);
            border-radius: 9999px;
            position: relative;
            cursor: pointer;
            touch-action: none;
            display: flex;
            align-items: center;
        }
        .volume-slider-fill {
            position: absolute;
            left: 0;
            top: 0;
            height: 100%;
            max-width: 100%;
            border-radius: 9999px;
            pointer-events: none;
            overflow: hidden;
        }
        .volume-slider-fill::after {
            content: '';
            position: absolute;
            right: 0;
            top: 0;
            bottom: 0;
            width: 28px;
            max-width: 100%;
            background: linear-gradient(to right, transparent 0%, rgba(0, 0, 0, 0.28) 100%);
            pointer-events: none;
        }
        .volume-slider-thumb {
            position: absolute;
            top: 50%;
            width: 14px;
            height: 14px;
            border-radius: 50%;
            transform: translate(-50%, -50%);
            box-shadow: -2px 0 6px rgba(0, 0, 0, 0.28), 0 1px 2px rgba(0, 0, 0, 0.2);
            filter: blur(0.5px);
            pointer-events: none;
            transition: transform 0.1s ease;
        }
        .volume-slider-track:hover .volume-slider-thumb,
        .volume-slider-track:active .volume-slider-thumb {
            transform: translate(-50%, -50%) scale(1.1);
        }
        .volume-slider-track.dragging .volume-slider-fill,
        .volume-slider-track.dragging .volume-slider-thumb {
            transition: none !important;
        }
        .volume-pct {
            font-size: 13px;
            font-weight: 600;
            color: rgba(255, 255, 255, 0.9);
            min-width: 32px;
            text-align: right;
            margin-left: 2px;
            margin-right: 2px;
            user-select: none;
            flex-shrink: 0;
            font-variant-numeric: tabular-nums;
        }

        /* --- Progress bar with seek handle --- */
        .progress-container {
            cursor: pointer;
            position: relative;
            width: 100%;
            padding: 4px 0;
            box-sizing: border-box;
            touch-action: none;
            z-index: 10;
        }
        .progress-container.readonly {
            cursor: default;
        }
        .progress-container.readonly .seek-handle {
            display: none;
        }
        .progress-bar {
            height: 6px;
            background: rgba(var(--rgb-primary-text-color), 0.12);
            border-radius: 0;
            overflow: visible;
            position: relative;
            backdrop-filter: blur(8px);
            -webkit-backdrop-filter: blur(8px);
        }
        .has-background .progress-bar {
            background: rgba(255, 255, 255, 0.15);
        }
        .progress-fill {
            height: 100%;
            border-radius: 0;
            transition: background-color 0.5s ease;
            background: var(--card-dominant-color, var(--primary-color));
            opacity: 0.65;
        }
        .seek-handle {
            position: absolute;
            top: 50%;
            width: 12px;
            height: 12px;
            border-radius: 50%;
            transform: translate(-50%, -50%);
            background: var(--card-dominant-color, var(--primary-color));
            box-shadow: 0 0 4px rgba(0,0,0,0.3);
            pointer-events: none;
            transition: background-color 0.5s ease, transform 0.2s ease;
        }

        /* --- Timestamps below progress bar --- */
        .timestamps {
            display: flex;
            justify-content: space-between;
            margin-top: 2px;
            padding: 0;
            position: relative;
            z-index: 10;
        }
        .time-elapsed,
        .time-remaining {
            font-size: 0.75rem;
            color: var(--secondary-text-color);
            opacity: 0.85;
            font-variant-numeric: tabular-nums;
            white-space: nowrap;
        }

        /* --- Empty & Error states --- */
        .empty-state, .error-state {
            text-align: center;
            padding: 20px;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            height: 100%;
            min-height: 140px;
            box-sizing: border-box;
        }
        .empty-state .card-content {
            padding: 0 !important;
            gap: 8px;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            overflow: visible;
            height: auto;
            min-height: 0;
        }
        .empty-state .logo-container.mini-icon {
            display: none;
        }
        .empty-state .logo-container.full-logo {
            display: flex;
            justify-content: center;
            opacity: 0.9;
            margin-bottom: 4px;
        }
        .empty-state img {
            max-width: 200px;
            height: auto;
        }
        .empty-state p {
            margin: 0;
            color: var(--secondary-text-color);
            font-size: 0.9rem;
            opacity: 0.7;
        }


        /* Compact empty state */
        @container now-playing (max-width: 250px) {
            .empty-state {
                padding: 14px 10px !important;
                min-height: 120px !important;
            }
            .empty-state .logo-container.full-logo {
                display: none;
            }
            .empty-state .logo-container.mini-icon {
                display: flex;
                opacity: 0.9;
                margin-bottom: 8px;
            }
            .empty-state img {
                max-width: 64px;
            }
            .empty-state p {
                font-size: 0.85rem;
                line-height: 1.25;
            }
        }

        /* Adjust layout when narrow */
        @container now-playing (max-width: 320px) {
            .title {
                font-size: 1.25rem;
                margin-bottom: 2px;
            }
        }

        /* Adjust layout when very narrow / minimized */
        @container now-playing (max-width: 380px) {
            .main-container {
                gap: 12px;
            }
            .title {
                font-size: 1.1rem;
                display: -webkit-box;
                -webkit-line-clamp: 2;
                -webkit-box-orient: vertical;
                overflow: hidden;
                white-space: normal;
            }
            .header-badge {
                font-size: 0.7rem;
                padding: 1px 5px;
            }
            .volume-slider-track,
            .volume-slider-thumb,
            .volume-slider-fill {
                display: none !important;
            }
            .volume-capsule {
                gap: 6px !important;
                padding: 0 8px !important;
                margin-top: 6px !important;
                margin-bottom: 6px !important;
            }
            .volume-pct {
                flex: 1 !important;
                text-align: center !important;
                margin: 0 !important;
            }
        }

        ha-card.compact-width .volume-slider-track,
        ha-card.tall-narrow .volume-slider-track,
        ha-card.very-tall-narrow .volume-slider-track,
        ha-card.micro-height .volume-slider-track,
        ha-card.compact-width .volume-slider-thumb,
        ha-card.tall-narrow .volume-slider-thumb,
        ha-card.very-tall-narrow .volume-slider-thumb,
        ha-card.micro-height .volume-slider-thumb,
        ha-card.compact-width .volume-slider-fill,
        ha-card.tall-narrow .volume-slider-fill,
        ha-card.very-tall-narrow .volume-slider-fill,
        ha-card.micro-height .volume-slider-fill {
            display: none !important;
        }
        ha-card.compact-width .volume-capsule,
        ha-card.tall-narrow .volume-capsule,
        ha-card.very-tall-narrow .volume-capsule,
        ha-card.micro-height .volume-capsule {
            gap: 6px !important;
            padding: 0 8px !important;
            margin-top: 6px !important;
            margin-bottom: 6px !important;
        }
        ha-card.compact-width .volume-pct,
        ha-card.tall-narrow .volume-pct,
        ha-card.very-tall-narrow .volume-pct,
        ha-card.micro-height .volume-pct {
            flex: 1 !important;
            text-align: center !important;
            margin: 0 !important;
        }

        ha-card:not(.empty-state):not(.error-state).compact-height .card-header {
            display: none !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .card-content,
        ha-card:not(.empty-state):not(.error-state).compact-height .jellyha-now-playing.has-background .card-content,
        .jellyha-now-playing.has-background ha-card:not(.empty-state):not(.error-state).compact-height .card-content {
            gap: 6px !important;
            padding: 10px 14px 8px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .title-row {
            gap: 6px !important;
            align-items: center !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .title {
            font-size: 1.25rem !important;
            line-height: 1.2 !important;
            margin: 0 !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .subtitle {
            font-size: 0.95rem !important;
            line-height: 1.2 !important;
            margin-bottom: 2px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .meta-line {
            margin-top: 2px !important;
            margin-bottom: 2px !important;
            gap: 3px 6px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .client-line {
            margin-top: 3px !important;
            line-height: 1.2 !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .header-actions {
            margin: 0 !important;
            height: 26px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .header-badge {
            margin-top: 0 !important;
            font-size: 0.75rem !important;
            padding: 1px 6px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .main-container {
            gap: 12px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .poster-container {
            min-height: 0;
            --short-badge-padding: 1px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .playback-controls {
            margin-bottom: 3px !important;
            gap: 8px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .volume-capsule {
            margin-top: 3px !important;
            margin-bottom: 3px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .progress-container {
            padding: 2px 0 !important;
            position: relative;
            z-index: 10;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .timestamps {
            margin-top: 2px !important;
            line-height: 1.1 !important;
            position: relative;
            z-index: 10;
        }

        /* Ultra-Compact Micro Mode (Overlay controls on poster) */
        @container now-playing (max-width: 250px) {
            .card-header {
                display: none !important;
            }
            .poster-badge {
                display: none !important;
            }
            .info-top {
                display: flex !important;
                padding: 0 !important;
                margin: 0 !important;
            }
            .info-top .meta-line, .info-top .client-line {
                display: none !important;
            }
            .info-top .title {
                font-size: 1.10rem !important;
                line-height: 1.1;
                margin-bottom: 2px !important;
                color: var(--card-dominant-color, white) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                overflow: hidden;
                display: -webkit-box;
                -webkit-line-clamp: 2;
                -webkit-box-orient: vertical;
                white-space: normal !important;
            }
            .info-top .subtitle {
                font-size: 0.95rem !important;
                color: var(--card-dominant-color, rgba(255, 255, 255, 0.8)) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                margin-bottom: 0 !important;
                overflow: hidden;
                white-space: nowrap !important;
                text-overflow: ellipsis !important;
                opacity: 0.9;
            }
            .card-content {
                padding: 10px !important;
                justify-content: center;
                gap: 0;
            }
            .main-container {
                justify-content: center;
                gap: 0;
                position: relative;
                width: max-content;
                margin: 0 auto;
                border-radius: 8px;
                transition: transform 0.2s ease-in-out;
            }
            .main-container:hover {
                transform: scale(1.02);
            }
            .poster-container {
                flex: 0 0 auto !important;
                height: 100% !important;
                aspect-ratio: 2 / 3;
                box-shadow: 0 4px 12px rgba(0,0,0,0.5);
            }
            .poster-container:hover {
                transform: none;
            }
            .info-container {
                position: absolute;
                top: 0;
                left: 0;
                width: 100%;
                height: 100%;
                transform: none;
                background: linear-gradient(to bottom, rgba(0,0,0,0.7) 0%, rgba(0,0,0,0.2) 20%, transparent 50%, rgba(0,0,0,0.2) 80%, rgba(0,0,0,0.7) 100%);
                display: flex;
                flex-direction: column;
                justify-content: space-between;
                border-radius: 8px;
                padding: 12px 10px 4px 10px;
                box-sizing: border-box;
                pointer-events: none;
                z-index: 5;
                overflow: visible;
            }
            .info-bottom {
                pointer-events: auto;
                flex: 0 0 auto;
            }
            .playback-controls {
                margin-bottom: 4px;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn) {
                --mdc-icon-button-size: 36px;
                --mdc-icon-size: 24px;
                background: rgba(255, 255, 255, 0.25) !important;
                color: white !important;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn):hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .playback-controls .play-pause-btn {
                background: rgba(255, 255, 255, 0.25) !important;
            }
            .playback-controls .play-pause-btn:hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .progress-container {
                padding: 0;
            }
            .progress-bar {
                height: 5px; /* Thicker bar */
                border-radius: 2.5px;
            }
            .seek-handle {
                width: 10px;
                height: 10px;
            }
            .timestamps {
                margin-top: 2px;
                padding: 0;
                justify-content: space-between !important;
            }
            .time-elapsed,
            .time-remaining {
                color: rgba(255, 255, 255, 0.8);
                text-shadow: 0 1px 3px rgba(0,0,0,0.5);
                font-size: 0.7rem;
            }
            .rewind-overlay span {
                font-size: 0.75rem !important;
                line-height: 1 !important;
                padding: 5px 8px 4px !important;
                white-space: nowrap;
            }
            .volume-slider-track,
            .volume-slider-thumb,
            .volume-slider-fill {
                display: none !important;
            }
            .volume-capsule {
                gap: 6px !important;
                padding: 0 8px !important;
                margin-top: 6px !important;
                margin-bottom: 6px !important;
            }
            .volume-pct {
                flex: 1 !important;
                text-align: center !important;
                margin: 0 !important;
            }
        }

        /* Height-Based Compact Mode */
        ha-card:not(.empty-state):not(.error-state).micro-height {
            .card-header {
                display: none !important;
            }
            .info-top {
                display: flex !important;
                padding: 0 !important;
                margin: 0 !important;
            }
            .info-top .meta-line, .info-top .client-line {
                display: none !important;
            }
            .info-top .title {
                font-size: 1.25rem !important;
                line-height: 1.1;
                margin-bottom: 2px !important;
                color: var(--card-dominant-color, white) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                overflow: hidden;
                display: -webkit-box;
                -webkit-line-clamp: 2;
                -webkit-box-orient: vertical;
                white-space: normal !important;
            }
            .info-top .subtitle {
                font-size: 0.95rem !important;
                color: var(--card-dominant-color, rgba(255, 255, 255, 0.8)) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                margin-bottom: 0 !important;
                overflow: hidden;
                white-space: nowrap !important;
                text-overflow: ellipsis !important;
                opacity: 0.9;
            }
            .card-content {
                padding: 10px !important;
                justify-content: center;
                gap: 0;
            }
            .main-container {
                justify-content: center;
                gap: 0;
                position: relative;
                width: max-content;
                margin: 0 auto;
                border-radius: 8px;
                transition: transform 0.2s ease-in-out;
            }
            .main-container:hover {
                transform: scale(1.02);
            }
            .poster-container {
                flex: 0 0 auto !important;
                height: 100% !important;
                aspect-ratio: 2 / 3;
                box-shadow: 0 4px 12px rgba(0,0,0,0.5);
            }
            .poster-container:hover {
                transform: none;
            }
            .info-container {
                position: absolute;
                top: 0;
                left: 0;
                width: 100%;
                height: 100%;
                transform: none;
                background: linear-gradient(to bottom, rgba(0,0,0,0.7) 0%, rgba(0,0,0,0.2) 20%, transparent 50%, rgba(0,0,0,0.2) 80%, rgba(0,0,0,0.7) 100%);
                display: flex;
                flex-direction: column;
                justify-content: space-between;
                border-radius: 8px;
                padding: 12px 10px 4px 10px;
                box-sizing: border-box;
                pointer-events: none;
                z-index: 5;
                overflow: visible;
            }
            .info-bottom {
                pointer-events: auto;
                flex: 0 0 auto;
            }
            .playback-controls {
                margin-bottom: 4px;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn) {
                --mdc-icon-button-size: 36px;
                --mdc-icon-size: 24px;
                background: rgba(255, 255, 255, 0.25) !important;
                color: white !important;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn):hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .playback-controls .play-pause-btn {
                background: rgba(255, 255, 255, 0.25) !important;
            }
            .playback-controls .play-pause-btn:hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .progress-container {
                padding: 0 4px;
            }
            .progress-bar {
                height: 5px;
                border-radius: 2.5px;
            }
            .seek-handle {
                width: 10px;
                height: 10px;
            }
            .timestamps {
                margin-top: 2px;
                padding: 0 4px;
                justify-content: space-between !important;
            }
            .time-elapsed,
            .time-remaining {
                color: rgba(255, 255, 255, 0.8);
                text-shadow: 0 1px 3px rgba(0,0,0,0.5);
                font-size: 0.7rem;
            }
            .rewind-overlay span {
                font-size: 0.75rem !important;
                line-height: 1 !important;
                padding: 5px 8px 4px !important;
                white-space: nowrap;
            }
            .volume-slider-track,
            .volume-slider-thumb,
            .volume-slider-fill {
                display: none !important;
            }
            .volume-capsule {
                gap: 6px !important;
                padding: 0 8px !important;
                margin-top: 6px !important;
                margin-bottom: 6px !important;
            }
            .volume-pct {
                flex: 1 !important;
                text-align: center !important;
                margin: 0 !important;
            }
        }

        /* Tall but Narrow Mode */
        ha-card:not(.empty-state):not(.error-state).tall-narrow {
            .card-header {
                display: none !important;
            }
            .poster-badge {
                display: none !important;
            }
            .info-top {
                display: flex !important;
                padding: 0 !important;
                margin: 0 !important;
            }
            .info-top .meta-line, .info-top .client-line {
                display: none !important;
            }
            .info-top .title {
                font-size: 1.25rem !important;
                line-height: 1.1;
                margin-bottom: 2px !important;
                color: var(--card-dominant-color, white) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                overflow: hidden;
                display: -webkit-box;
                -webkit-line-clamp: 2;
                -webkit-box-orient: vertical;
                white-space: normal !important;
            }
            .info-top .subtitle {
                font-size: 0.95rem !important;
                color: var(--card-dominant-color, rgba(255, 255, 255, 0.8)) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                margin-bottom: 0 !important;
                overflow: hidden;
                white-space: nowrap !important;
                text-overflow: ellipsis !important;
                opacity: 0.9;
            }
            .card-content {
                padding: 10px !important;
                justify-content: center;
                gap: 0;
            }
            .main-container {
                justify-content: center;
                gap: 0;
                position: relative;
                width: max-content;
                margin: 0 auto;
                border-radius: 8px;
                transition: transform 0.2s ease-in-out;
            }
            .main-container:hover {
                transform: scale(1.02);
            }
            .poster-container {
                flex: 0 0 auto !important;
                height: 100% !important;
                aspect-ratio: 2 / 3;
                box-shadow: 0 4px 12px rgba(0,0,0,0.5);
            }
            .poster-container:hover {
                transform: none;
            }
            .info-container {
                position: absolute;
                top: 0;
                left: 0;
                width: 100%;
                height: 100%;
                transform: none;
                background: linear-gradient(to bottom, rgba(0,0,0,0.7) 0%, rgba(0,0,0,0.2) 20%, transparent 50%, rgba(0,0,0,0.2) 80%, rgba(0,0,0,0.7) 100%);
                display: flex;
                flex-direction: column;
                justify-content: space-between;
                border-radius: 8px;
                padding: 12px 10px 4px 10px;
                box-sizing: border-box;
                pointer-events: none;
                z-index: 5;
                overflow: visible;
            }
            .info-bottom {
                pointer-events: auto;
                flex: 0 0 auto;
            }
            .playback-controls {
                margin-bottom: 4px;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn) {
                --mdc-icon-button-size: 36px;
                --mdc-icon-size: 24px;
                background: rgba(255, 255, 255, 0.25) !important;
                color: white !important;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn):hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .playback-controls .play-pause-btn {
                background: rgba(255, 255, 255, 0.25) !important;
            }
            .playback-controls .play-pause-btn:hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .progress-container {
                padding: 0 4px;
            }
            .progress-bar {
                height: 5px;
                border-radius: 2.5px;
            }
            .seek-handle {
                width: 10px;
                height: 10px;
            }
            .timestamps {
                margin-top: 2px;
                padding: 0 4px;
                justify-content: space-between !important;
            }
            .time-elapsed,
            .time-remaining {
                color: rgba(255, 255, 255, 0.8);
                text-shadow: 0 1px 3px rgba(0,0,0,0.5);
                font-size: 0.7rem;
            }
            .rewind-overlay span {
                font-size: 0.75rem !important;
                line-height: 1 !important;
                padding: 5px 8px 4px !important;
                white-space: nowrap;
            }
            .volume-slider-track,
            .volume-slider-thumb,
            .volume-slider-fill {
                display: none !important;
            }
            .volume-capsule {
                gap: 6px !important;
                padding: 0 8px !important;
                margin-top: 6px !important;
                margin-bottom: 6px !important;
            }
            .volume-pct {
                flex: 1 !important;
                text-align: center !important;
                margin: 0 !important;
            }
        }

        /* Very Tall but Narrow Mode */
        ha-card:not(.empty-state):not(.error-state).very-tall-narrow {
            .card-header {
                display: none !important;
            }
            .poster-badge {
                display: none !important;
            }
            .info-top {
                display: flex !important;
                padding: 0 !important;
                margin: 0 !important;
            }
            .info-top .meta-line, .info-top .client-line {
                display: none !important;
            }
            .info-top .title {
                font-size: 1.25rem !important;
                line-height: 1.1;
                margin-bottom: 2px !important;
                color: var(--card-dominant-color, white) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                overflow: hidden;
                display: -webkit-box;
                -webkit-line-clamp: 2;
                -webkit-box-orient: vertical;
                white-space: normal !important;
            }
            .info-top .subtitle {
                font-size: 0.95rem !important;
                color: var(--card-dominant-color, rgba(255, 255, 255, 0.8)) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                margin-bottom: 0 !important;
                overflow: hidden;
                white-space: nowrap !important;
                text-overflow: ellipsis !important;
                opacity: 0.9;
            }
            .card-content {
                padding: 10px !important;
                justify-content: center;
                gap: 0;
            }
            .main-container {
                justify-content: center;
                gap: 0;
                position: relative;
                width: max-content;
                margin: 0 auto;
                border-radius: 8px;
                transition: transform 0.2s ease-in-out;
            }
            .main-container:hover {
                transform: scale(1.02);
            }
            .poster-container {
                flex: 0 0 auto !important;
                height: 100% !important;
                aspect-ratio: 2 / 3;
                box-shadow: 0 4px 12px rgba(0,0,0,0.5);
            }
            .poster-container:hover {
                transform: none;
            }
            .info-container {
                position: absolute;
                top: 0;
                left: 0;
                width: 100%;
                height: 100%;
                transform: none;
                background: linear-gradient(to bottom, rgba(0,0,0,0.85) 0%, rgba(0,0,0,0.3) 25%, transparent 45%, transparent 55%, rgba(0,0,0,0.4) 75%, rgba(0,0,0,0.7) 100%);
                display: flex;
                flex-direction: column;
                justify-content: space-between;
                border-radius: 8px;
                padding: 10px;
                box-sizing: border-box;
                pointer-events: none;
                z-index: 5;
                overflow: visible;
            }
            .info-bottom {
                pointer-events: auto;
                flex: 0 0 auto;
            }
            .playback-controls {
                margin-bottom: 8px;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn) {
                --mdc-icon-button-size: 36px;
                --mdc-icon-size: 24px;
                background: rgba(255, 255, 255, 0.25) !important;
                color: white !important;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn):hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .playback-controls .play-pause-btn {
                background: rgba(255, 255, 255, 0.25) !important;
            }
            .playback-controls .play-pause-btn:hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .progress-container {
                padding: 0 4px;
            }
            .progress-bar {
                height: 5px;
                border-radius: 2.5px;
            }
            .seek-handle {
                width: 10px;
                height: 10px;
            }
            .timestamps {
                margin-top: 5px;
                padding: 0 4px;
                justify-content: space-between !important;
            }
            .time-elapsed,
            .time-remaining {
                color: rgba(255, 255, 255, 0.8);
                text-shadow: 0 1px 3px rgba(0,0,0,0.5);
                font-size: 0.7rem;
            }
            .rewind-overlay span {
                font-size: 0.75rem !important;
                line-height: 1 !important;
                padding: 5px 8px 4px !important;
                white-space: nowrap;
            }
            .volume-slider-track,
            .volume-slider-thumb,
            .volume-slider-fill {
                display: none !important;
            }
            .volume-capsule {
                gap: 6px !important;
                padding: 0 8px !important;
                margin-top: 6px !important;
                margin-bottom: 6px !important;
            }
            .volume-pct {
                flex: 1 !important;
                text-align: center !important;
                margin: 0 !important;
            }
        }

        /* =========================================================================
           Ambient Idle Showcase Styles
           ========================================================================= */
        .idle-showcase-card {
            position: relative;
            min-height: 180px;
            overflow: hidden;
            display: flex;
            flex-direction: column;
            justify-content: flex-end !important;
            box-sizing: border-box;
            cursor: default;
            user-select: none;
            border-radius: var(--ha-card-border-radius, 12px);
            background: #111;
        }

        .idle-backdrop-container {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            overflow: hidden;
            pointer-events: none;
        }

        .idle-backdrop-img {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            object-fit: cover;
            object-position: center;
            opacity: 1;
            transition: opacity 0.8s ease-in-out;
            will-change: opacity;
        }

        .idle-backdrop-img.prev-backdrop {
            z-index: 2;
        }

        .idle-backdrop-img.prev-backdrop.fade-out {
            opacity: 0;
        }

        .idle-backdrop-scrim {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: linear-gradient(
                180deg,
                rgba(0, 0, 0, 0.35) 0%,
                rgba(0, 0, 0, 0) 25%,
                rgba(0, 0, 0, 0) 55%,
                rgba(0, 0, 0, 0.22) 72%,
                rgba(0, 0, 0, 0.55) 88%,
                rgba(0, 0, 0, 0.82) 100%
            );
            pointer-events: none;
            z-index: 3;
        }

        .idle-bottom-content {
            position: relative;
            z-index: 4;
            padding: 16px 20px 20px 20px;
            display: flex;
            flex-direction: column;
            gap: 0 !important;
            margin-top: auto;
        }

        ha-card .idle-title,
        .idle-title {
            margin: 0 !important;
            padding: 0 !important;
            font-size: 1.35rem;
            font-weight: 700;
            line-height: 1.2;
            color: #ffffff !important;
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.65);
            display: -webkit-box;
            -webkit-line-clamp: 2;
            -webkit-box-orient: vertical;
            overflow: hidden;
        }

        ${sharedMetaRowStyles}

        .idle-overview {
            margin: 2px 0 0 0 !important;
            font-size: 12px !important;
            line-height: 1.35;
            color: rgba(255, 255, 255, 0.72);
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.85);
            display: -webkit-box;
            -webkit-line-clamp: 2;
            -webkit-box-orient: vertical;
            overflow: hidden;
        }

        .idle-card-mode {
            cursor: default;
        }

        .idle-card-mode .info-container {
            justify-content: flex-start;
        }

        .idle-card-mode .poster-container {
            position: relative;
            overflow: hidden;
        }

        .idle-card-mode .poster-container .idle-poster-img {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            object-fit: cover;
            border-radius: 8px;
        }

        .idle-card-mode .poster-container .idle-poster-img.prev-poster {
            z-index: 2;
            opacity: 1;
            transition: opacity 0.8s ease-in-out;
            will-change: opacity;
        }

        .idle-card-mode .poster-container .idle-poster-img.prev-poster.fade-out {
            opacity: 0;
        }

        .idle-card-mode .idle-card-bg-container {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            overflow: hidden;
            pointer-events: none;
            z-index: 0;
            border-radius: var(--ha-card-border-radius, 12px);
            background: #111;
        }

        .idle-card-mode .idle-card-bg-img {
            position: absolute;
            top: -5%;
            left: -5%;
            width: 110%;
            height: 110%;
            object-fit: cover;
            object-position: center;
            filter: blur(5px) brightness(0.72);
            opacity: 1;
        }

        .idle-card-mode .card-overlay {
            background: linear-gradient(to bottom, rgba(0, 0, 0, 0.22) 0%, rgba(0, 0, 0, 0.52) 100%);
        }

        .idle-card-mode .idle-card-bg-img.prev-bg {
            z-index: 1;
            opacity: 1;
            transition: opacity 0.8s ease-in-out;
            will-change: opacity;
        }

        .idle-card-mode .idle-card-bg-img.prev-bg.fade-out {
            opacity: 0;
        }

        .idle-card-mode .title {
            color: #ffffff !important;
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.65);
            margin-top: 4px;
            margin-bottom: 0;
            line-height: 1.25;
        }

        .idle-showcase-card .subtitle-row,
        .idle-card-mode .subtitle-row {
            margin-top: 5px;
            margin-bottom: 0;
        }

        .idle-showcase-card .subtitle,
        .idle-card-mode .subtitle,
        .idle-bottom-content .subtitle {
            font-size: 1.05rem;
            font-weight: 400;
            color: rgba(255, 255, 255, 0.78);
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.85);
            margin: 0;
            line-height: 1.25;
            display: inline-block;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            max-width: 100%;
        }

        /* Movie / no subtitle: Title followed directly by meta row */
        .idle-card-mode .title-row + .meta-line,
        .idle-card-mode .title-row + .idle-meta-row,
        .idle-showcase-card .title-row + .idle-meta-row {
            margin-top: 8px !important;
            margin-bottom: 6px !important;
        }

        /* Episode / with subtitle: Subtitle row followed by meta row */
        .idle-card-mode .subtitle-row + .meta-line,
        .idle-card-mode .subtitle-row + .idle-meta-row,
        .idle-showcase-card .subtitle-row + .idle-meta-row {
            margin-top: 5px !important;
            margin-bottom: 6px !important;
        }

        .idle-card-desc {
            font-size: 12px !important;
            color: rgba(255, 255, 255, 0.72);
            line-height: 1.35;
            margin-top: 2px;
            display: -webkit-box;
            -webkit-line-clamp: 3;
            -webkit-box-orient: vertical;
            overflow: hidden;
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.8);
        }

        .idle-showcase-card .idle-meta-row,
        .idle-card-mode .idle-meta-row,
        .idle-card-mode .meta-line,
        .idle-showcase-card .meta-text,
        .idle-card-mode .meta-text,
        .idle-showcase-card .meta-dot,
        .idle-card-mode .meta-dot,
        .idle-showcase-card .rating-pill,
        .idle-card-mode .rating-pill,
        .idle-showcase-card .genre-pill,
        .idle-card-mode .genre-pill {
            font-size: 12px !important;
        }

        @container now-playing (max-width: 320px) {
            .idle-overview {
                display: none !important;
            }
            .idle-title {
                font-size: 1.15rem !important;
            }
        }

        @container now-playing (max-width: 250px) {
            .idle-meta-row .idle-genre-pill {
                display: none !important;
            }
            .idle-bottom-content {
                padding: 10px !important;
            }
            .idle-title {
                font-size: 1rem !important;
            }
        }

        /* =========================================================================
           Full Artwork Playback Mode Styles
           ========================================================================= */
        .full-art-playing-card {
            position: relative;
            height: 100%;
            min-height: 0;
            overflow: hidden;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            box-sizing: border-box;
            border-radius: var(--ha-card-border-radius, 12px);
            background: #111;
        }

        .full-art-playing-card .full-art-backdrop-container {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            overflow: hidden;
            pointer-events: none;
            z-index: 0;
        }

        .full-art-playing-card .full-art-hero-img {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            object-fit: cover;
            object-position: center center;
            opacity: 1;
            transition: opacity 0.5s ease;
        }

        .full-art-playing-card .full-art-hero-img.poster-source {
            object-position: center 15%;
        }

        .full-art-playing-card .full-art-hero-img.fit-contain {
            object-fit: contain !important;
            object-position: center center !important;
        }

        .full-art-playing-card .full-art-hero-img.fit-cover {
            object-fit: cover;
        }

        .full-art-playing-card.fit-contain {
            background: #000;
        }

        .full-art-playing-card .full-art-scrim {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: linear-gradient(
                180deg,
                rgba(0, 0, 0, 0.72) 0%,
                rgba(0, 0, 0, 0.45) 22%,
                rgba(0, 0, 0, 0.12) 42%,
                rgba(0, 0, 0, 0.45) 68%,
                rgba(0, 0, 0, 0.82) 88%,
                rgba(0, 0, 0, 0.95) 100%
            );
            pointer-events: none;
            z-index: 1;
        }

        .full-art-playing-card .full-art-top-overlay {
            position: relative;
            z-index: 3;
            display: flex;
            flex-direction: column;
            gap: 4px;
            padding: 12px 16px 0 16px;
            box-sizing: border-box;
        }

        .full-art-playing-card .full-art-top-overlay .card-header {
            margin: 0 0 2px 0;
            padding: 0;
            color: #fff;
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.85);
            font-size: 1.05rem;
            font-weight: 500;
        }

        .full-art-playing-card .full-art-header-row {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            min-height: 28px;
        }

        .full-art-playing-card .full-art-header-row .title-row {
            display: flex;
            align-items: center;
            gap: 8px;
            flex: 1;
            min-width: 0;
            margin: 0;
        }

        .full-art-playing-card .full-art-header-row .title {
            font-size: 1.35rem;
            font-weight: 700;
            line-height: 1.2;
            color: #ffffff;
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.85);
            display: -webkit-box;
            -webkit-line-clamp: 2;
            -webkit-box-orient: vertical;
            overflow: hidden;
            margin: 0;
        }

        .full-art-playing-card .full-art-header-row .header-actions {
            display: flex;
            align-items: center;
            gap: 8px;
            margin-left: auto;
            flex-shrink: 0;
        }

        .full-art-playing-card .full-art-top-overlay .subtitle {
            font-size: 0.95rem;
            font-weight: 400;
            color: rgba(255, 255, 255, 0.85);
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.8);
            line-height: 1.2;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }

        .full-art-playing-card .full-art-top-overlay .client-line {
            font-size: 0.8rem;
            color: rgba(255, 255, 255, 0.75);
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.8);
            line-height: 1.2;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }

        .full-art-playing-card .full-art-overview {
            font-size: 12px;
            color: rgba(255, 255, 255, 0.75);
            line-height: 1.35;
            display: -webkit-box;
            -webkit-line-clamp: 2;
            -webkit-box-orient: vertical;
            overflow: hidden;
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.8);
        }

        .full-art-playing-card .full-art-bottom-overlay {
            position: relative;
            z-index: 3;
            padding: 8px 16px 12px 16px;
            display: flex;
            flex-direction: column;
            gap: 4px;
            margin-top: auto;
            box-sizing: border-box;
            flex-shrink: 0;
        }

        .full-art-playing-card .playback-controls {
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 12px;
            margin: 2px 0;
            flex-shrink: 0;
        }

        .full-art-playing-card .volume-capsule {
            margin: 2px 0 !important;
            flex-shrink: 0;
        }

        .full-art-playing-card .progress-container {
            width: 100%;
            margin-top: 2px;
            flex-shrink: 0;
            box-sizing: border-box;
        }

        .full-art-playing-card .timestamps {
            display: flex;
            justify-content: space-between;
            font-size: 0.75rem;
            color: rgba(255, 255, 255, 0.85);
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.7);
            margin-top: 2px;
            margin-bottom: 2px;
            line-height: 1.2;
            flex-shrink: 0;
            padding: 0 2px;
            overflow: visible;
        }

        @container now-playing (max-width: 380px) {
            .full-art-playing-card .full-art-top-overlay {
                padding: 10px 12px 0 12px;
                gap: 3px;
            }
            .full-art-playing-card .full-art-header-row .title {
                font-size: 1.15rem;
            }
            .full-art-playing-card .full-art-bottom-overlay {
                padding: 6px 12px 10px 12px;
                gap: 3px;
            }
            .full-art-playing-card .playback-controls {
                gap: 6px;
            }
        }

        /* Skip Segment Pill (matches playback button aesthetic, anchored right so controls stay centered) */
        .skip-segment-row {
            display: flex;
            justify-content: flex-end;
            margin-bottom: 4px;
            flex-shrink: 0;
        }

        .skip-segment-pill {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 6px;
            height: 38px;
            box-sizing: border-box;
            padding: 0 16px;
            border-radius: 9999px;
            border: none;
            background: rgba(var(--rgb-primary-text-color), 0.08);
            backdrop-filter: blur(16px);
            -webkit-backdrop-filter: blur(16px);
            box-shadow: 0 4px 16px rgba(0, 0, 0, 0.28);
            color: var(--primary-text-color);
            font-size: 0.84rem;
            font-weight: 600;
            letter-spacing: 0.01em;
            white-space: nowrap;
            flex-shrink: 0;
            cursor: pointer;
            transition: background 0.2s, transform 0.15s ease;
            animation: skipPillFadeIn 0.2s ease-out;
        }

        .playback-controls .skip-segment-pill {
            position: absolute;
            right: 0;
            top: 50%;
            transform: translateY(-50%);
        }

        .skip-segment-pill:hover:not(:disabled) {
            background: rgba(var(--rgb-primary-text-color), 0.15);
        }

        .jellyha-now-playing.has-background .skip-segment-pill,
        .full-art-playing-card .skip-segment-pill {
            background: rgba(255, 255, 255, 0.15);
            color: #ffffff;
            text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5);
        }

        .jellyha-now-playing.has-background .skip-segment-pill:hover:not(:disabled),
        .full-art-playing-card .skip-segment-pill:hover:not(:disabled) {
            background: rgba(255, 255, 255, 0.25);
        }

        .skip-segment-pill:active:not(:disabled) {
            transform: scale(0.96);
        }

        .playback-controls .skip-segment-pill:active:not(:disabled) {
            transform: translateY(-50%) scale(0.96);
        }

        .skip-segment-pill ha-icon {
            --mdc-icon-size: 16px;
            flex-shrink: 0;
        }

        .skip-segment-pill span {
            line-height: 1.1;
        }

        .skip-segment-pill.skipping ha-icon {
            animation: spin 1s linear infinite;
        }

        @container now-playing (max-width: 420px) {
            .playback-controls .skip-segment-pill {
                padding: 0 11px;
                font-size: 0.68rem;
                white-space: normal;
                text-align: center;
                max-width: 78px;
                line-height: 1.08;
            }
        }

        @container now-playing (max-width: 300px) {
            .playback-controls .skip-segment-pill {
                padding: 0 8px;
                font-size: 0.62rem;
                max-width: 64px;
            }
        }

        @keyframes skipPillFadeIn {
            from { opacity: 0; }
            to { opacity: 1; }
        }

        /* Follow-Me Transfer Button & Popover */
        .title-row {
            margin-bottom: 4px;
        }

        .header-action-btn.transfer-btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 26px;
            height: 26px;
            border-radius: 50%;
            border: 1px solid rgba(255, 255, 255, 0.16);
            background: rgba(255, 255, 255, 0.08);
            color: rgba(255, 255, 255, 0.9);
            cursor: pointer;
            padding: 0;
            flex-shrink: 0;
            transition: background 0.15s ease, border-color 0.15s ease, transform 0.15s ease;
        }

        .header-action-btn.transfer-btn:hover,
        .header-action-btn.transfer-btn.active {
            background: rgba(255, 255, 255, 0.2);
            border-color: rgba(255, 255, 255, 0.4);
        }

        .header-action-btn.transfer-btn ha-icon {
            --mdc-icon-size: 15px;
        }

        .transfer-backdrop {
            position: absolute;
            inset: 0;
            z-index: 40;
            background: rgba(0, 0, 0, 0.25);
        }

        .transfer-popover {
            position: absolute;
            top: 46px;
            right: 12px;
            z-index: 50;
            min-width: 210px;
            max-width: 260px;
            max-height: 220px;
            overflow-y: auto;
            border-radius: 12px;
            background: rgba(18, 22, 32, 0.92);
            backdrop-filter: blur(18px);
            -webkit-backdrop-filter: blur(18px);
            border: 1px solid rgba(255, 255, 255, 0.18);
            box-shadow: 0 12px 32px rgba(0, 0, 0, 0.55);
            padding: 6px;
            color: #ffffff;
        }

        .transfer-popover-header {
            font-size: 0.72rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: rgba(255, 255, 255, 0.6);
            padding: 6px 10px 4px;
        }

        .transfer-target-list {
            display: flex;
            flex-direction: column;
            gap: 2px;
        }

        .transfer-target-item {
            display: flex;
            align-items: center;
            gap: 8px;
            width: 100%;
            padding: 7px 10px;
            border: none;
            border-radius: 8px;
            background: transparent;
            color: #ffffff;
            font-size: 0.84rem;
            text-align: left;
            cursor: pointer;
            transition: background 0.15s ease;
        }

        .transfer-target-item:hover:not(:disabled) {
            background: rgba(255, 255, 255, 0.14);
        }

        .transfer-target-item ha-icon {
            --mdc-icon-size: 18px;
            flex-shrink: 0;
            color: rgba(255, 255, 255, 0.85);
        }

        .transfer-target-item.busy ha-icon {
            animation: spin 1s linear infinite;
        }

        .transfer-error {
            font-size: 0.74rem;
            color: #fca5a5;
            background: rgba(239, 68, 68, 0.16);
            border: 1px solid rgba(239, 68, 68, 0.35);
            border-radius: 6px;
            padding: 5px 8px;
            margin: 2px 4px 6px;
            line-height: 1.3;
        }

        .transfer-target-text {
            flex: 1;
            min-width: 0;
            display: flex;
            flex-direction: column;
        }

        .transfer-target-name {
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }

        .transfer-target-sub {
            font-size: 0.68rem;
            color: rgba(255, 255, 255, 0.55);
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }

        .transfer-status-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            flex-shrink: 0;
        }

        .transfer-status-dot.playing { background: #22c55e; }
        .transfer-status-dot.ready { background: #38bdf8; }
        .transfer-status-dot.off { background: rgba(255, 255, 255, 0.3); }

    `;

}
