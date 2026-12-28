import { LitElement, html, render, nothing, TemplateResult } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import { HomeAssistant, MediaItem, MediaStreamInfo, LiveTvChannel, LiveTvProgram } from '../shared/types';

export interface BrowserPlayerParams {
    hass: HomeAssistant;
    item: MediaItem;
    configEntryId?: string;
    serverEntityId?: string;
    subtitleMode?: 'auto' | 'none' | 'forced_only' | 'custom' | string;
    subtitleLanguage?: string;
    audioStreamIndex?: number;
    liveTvChannel?: LiveTvChannel;
}

export interface BrowserPlayerSubtitleTrack {
    index: number;
    label: string;
    lang: string;
    url: string;
    isDefault: boolean;
}

export interface BrowserPlayerAudioTrack {
    index: number;
    label: string;
    shortLang: string;
    details: string;
    isDefault: boolean;
}

const LANG_NAMES: Record<string, { name: string; short: string }> = {
    eng: { name: 'English', short: 'ENG' },
    en: { name: 'English', short: 'ENG' },
    slv: { name: 'Slovenian', short: 'SLV' },
    sl: { name: 'Slovenian', short: 'SLV' },
    hrv: { name: 'Croatian', short: 'HRV' },
    hr: { name: 'Croatian', short: 'HRV' },
    srp: { name: 'Serbian', short: 'SRP' },
    sr: { name: 'Serbian', short: 'SRP' },
    bos: { name: 'Bosnian', short: 'BOS' },
    bs: { name: 'Bosnian', short: 'BOS' },
    deu: { name: 'German', short: 'DEU' },
    ger: { name: 'German', short: 'DEU' },
    de: { name: 'German', short: 'DEU' },
    fra: { name: 'French', short: 'FRA' },
    fre: { name: 'French', short: 'FRA' },
    fr: { name: 'French', short: 'FRA' },
    spa: { name: 'Spanish', short: 'SPA' },
    es: { name: 'Spanish', short: 'SPA' },
    ita: { name: 'Italian', short: 'ITA' },
    it: { name: 'Italian', short: 'ITA' },
    jpn: { name: 'Japanese', short: 'JPN' },
    ja: { name: 'Japanese', short: 'JPN' },
    kor: { name: 'Korean', short: 'KOR' },
    ko: { name: 'Korean', short: 'KOR' },
    zho: { name: 'Chinese', short: 'ZHO' },
    chi: { name: 'Chinese', short: 'ZHO' },
    zh: { name: 'Chinese', short: 'ZHO' },
    rus: { name: 'Russian', short: 'RUS' },
    ru: { name: 'Russian', short: 'RUS' },
    pol: { name: 'Polish', short: 'POL' },
    pl: { name: 'Polish', short: 'POL' },
    ces: { name: 'Czech', short: 'CES' },
    cze: { name: 'Czech', short: 'CES' },
    cs: { name: 'Czech', short: 'CES' },
    hun: { name: 'Hungarian', short: 'HUN' },
    hu: { name: 'Hungarian', short: 'HUN' },
    nld: { name: 'Dutch', short: 'NLD' },
    dut: { name: 'Dutch', short: 'NLD' },
    nl: { name: 'Dutch', short: 'NLD' },
    por: { name: 'Portuguese', short: 'POR' },
    pt: { name: 'Portuguese', short: 'POR' },
};

const TEXT_SUBTITLE_CODECS = new Set([
    'subrip', 'srt', 'vtt', 'webvtt', 'mov_text', 'ass', 'ssa', 'text', 'ttml'
]);

const LANG_3_TO_2: Record<string, string> = {
    slv: 'sl',
    eng: 'en',
    deu: 'de',
    ger: 'de',
    fre: 'fr',
    fra: 'fr',
    spa: 'es',
    ita: 'it',
    dut: 'nl',
    nld: 'nl',
    hrv: 'hr',
    srp: 'sr',
    bos: 'bs',
    rus: 'ru',
    pol: 'pl',
    ces: 'cs',
    cze: 'cs',
    hun: 'hu',
    jpn: 'ja',
    zho: 'zh',
    chi: 'zh',
};

function matchSubtitleLanguage(streamLang?: string, streamTitle?: string, targetLang?: string): boolean {
    if (!targetLang) return false;
    const target = targetLang.trim().toLowerCase();
    if (!target) return false;

    const baseGroups: Set<string>[] = [
        new Set(['sl', 'slv', 'slovenian', 'slovenski']),
        new Set(['en', 'eng', 'english']),
        new Set(['de', 'ger', 'deu', 'german', 'deutsch']),
        new Set(['fr', 'fre', 'fra', 'french', 'francais', 'français']),
        new Set(['es', 'spa', 'spanish', 'espanol', 'español']),
        new Set(['it', 'ita', 'italian', 'italiano']),
        new Set(['nl', 'dut', 'nld', 'dutch', 'nederlands']),
        new Set(['hr', 'hrv', 'croatian', 'hrvatski']),
        new Set(['sr', 'srp', 'serbian', 'srpski']),
        new Set(['bs', 'bos', 'bosnian', 'bosanski']),
        new Set(['ru', 'rus', 'russian']),
        new Set(['pl', 'pol', 'polish', 'polski']),
        new Set(['cs', 'cze', 'ces', 'czech']),
        new Set(['hu', 'hun', 'hungarian', 'magyar']),
        new Set(['ja', 'jpn', 'japanese']),
        new Set(['zh', 'zho', 'chi', 'chinese', 'zhs', 'zht']),
    ];

    const sLang = (streamLang || '').trim().toLowerCase();
    const sTitle = (streamTitle || '').trim().toLowerCase();

    let targetGroup: Set<string> | undefined;
    for (const group of baseGroups) {
        if (group.has(target)) {
            targetGroup = group;
            break;
        }
    }

    if (targetGroup) {
        if (targetGroup.has(sLang)) return true;
        if (sTitle && Array.from(targetGroup).some(t => sTitle.includes(t))) return true;
    } else {
        if (sLang === target || sLang.startsWith(target)) return true;
        if (sTitle.includes(target)) return true;
    }

    return false;
}

@customElement('jellyha-browser-player')
export class JellyHABrowserPlayer extends LitElement {
    @property({ attribute: false }) public hass!: HomeAssistant;
    @state() private _open = false;
    @state() private _loading = false;
    @state() private _error?: string;
    @state() private _streamUrl?: string;
    @state() private _mimeType = 'video/mp4';
    @state() private _playMethod: 'DirectPlay' | 'Transcode' = 'DirectPlay';
    @state() private _playSessionId?: string;
    @state() private _hlsToken?: string;
    @state() private _item?: MediaItem;
    @state() private _subtitleTracks: BrowserPlayerSubtitleTrack[] = [];
    @state() private _audioTracks: BrowserPlayerAudioTrack[] = [];
    @state() private _selectedAudioIndex?: number;
    @state() private _audioMenuOpen = false;
    @state() private _liveTvChannel?: LiveTvChannel;

    private _portalContainer: HTMLElement | null = null;
    private _hlsInstance?: any;
    private _lastParams?: BrowserPlayerParams;
    private _epgTickTimer: number | null = null;

    public connectedCallback(): void {
        super.connectedCallback();
        window.addEventListener('keydown', this._handleKeyDown);
    }

    public disconnectedCallback(): void {
        super.disconnectedCallback();
        window.removeEventListener('keydown', this._handleKeyDown);
        this.close();
        this._destroyPortal();
    }

    private _handleKeyDown = (e: KeyboardEvent) => {
        if (e.key === 'Escape' && this._open) {
            if (this._audioMenuOpen) {
                this._audioMenuOpen = false;
                this._renderPortal();
                e.stopPropagation();
                return;
            }
            this.close();
            e.stopPropagation();
        }
    };

    public async play(params: BrowserPlayerParams): Promise<void> {
        // Clean up any previously active playback session first
        this._teardownActiveSession();

        this._lastParams = params;
        this.hass = params.hass;
        this._item = params.item;
        this._liveTvChannel = params.liveTvChannel;
        this._open = true;
        this._loading = true;
        this._error = undefined;
        this._streamUrl = undefined;
        this._subtitleTracks = [];
        this._audioTracks = [];
        this._selectedAudioIndex = undefined;
        this._audioMenuOpen = false;
        this._mimeType = params.item.type === 'Audio' ? 'audio/mp4' : 'video/mp4';

        this._stopEpgTickTimer();
        if (this._liveTvChannel) {
            this._epgTickTimer = globalThis.setInterval(() => {
                if (this._open && this._liveTvChannel) {
                    this._renderPortal();
                }
            }, 30000) as unknown as number;
        }

        this._ensurePortal();
        this._renderPortal();

        try {
            let playItem = params.item;
            let entryId = params.configEntryId || playItem.config_entry_id || (playItem as any).entry_id;
            if (!entryId && params.serverEntityId && params.hass.states[params.serverEntityId]) {
                entryId = params.hass.states[params.serverEntityId]?.attributes?.config_entry_id;
            }
            if (!entryId) {
                const foundEntity = Object.values(params.hass.states).find(
                    (s: any) => s?.entity_id?.startsWith('sensor.jellyha') && s?.attributes?.config_entry_id
                );
                if (foundEntity) {
                    entryId = (foundEntity.attributes as any)?.config_entry_id;
                }
            }

            // If series, resolve next up episode first if possible
            if (playItem.type === 'Series' || playItem.type === 'Season') {
                try {
                    const nextUpRes = await params.hass.callWS<{ item: MediaItem | null }>({
                        type: 'jellyha/get_next_up',
                        series_id: playItem.id,
                        ...(entryId ? { config_entry_id: entryId } : {}),
                        ...(params.serverEntityId ? { server_entity_id: params.serverEntityId } : {}),
                    });
                    if (nextUpRes?.item) {
                        playItem = nextUpRes.item;
                        this._item = playItem;
                    }
                } catch (e) {
                    console.debug('JellyHA: Could not resolve next up episode for series', e);
                }
            }

            // If video item and media_streams is missing or empty, fetch details via jellyha/get_item
            if (playItem.type !== 'Audio' && (!playItem.media_streams || playItem.media_streams.length === 0)) {
                try {
                    const itemRes = await params.hass.callWS<{ item: MediaItem | null }>({
                        type: 'jellyha/get_item',
                        item_id: playItem.id,
                        ...(entryId ? { config_entry_id: entryId } : {}),
                        ...(params.serverEntityId ? { server_entity_id: params.serverEntityId } : {}),
                    });
                    if (itemRes?.item?.media_streams) {
                        playItem = { ...playItem, media_streams: itemRes.item.media_streams };
                        this._item = playItem;
                    }
                } catch (e) {
                    console.debug('JellyHA: Could not fetch detailed media_streams for item', e);
                }
            }

            this._audioTracks = this._resolveAudioTracks(playItem);
            const defaultAudio = this._audioTracks.find(t => t.isDefault) || this._audioTracks[0];
            this._selectedAudioIndex = defaultAudio?.index;

            const streamInfo = await this._resolveStream({ ...params, item: playItem });
            if (!this._open) {
                // If user closed dialog while resolution was in-flight, terminate transcode immediately
                this._teardownActiveSession();
                return;
            }

            this._streamUrl = streamInfo.url;
            this._mimeType = streamInfo.mimeType;

            if (entryId) {
                const rawTracks = this._resolveSubtitles(playItem, entryId, params);
                // Sign each subtitle track URL so Home Assistant authorizes the browser's track request
                this._subtitleTracks = await Promise.all(
                    rawTracks.map(async (t) => {
                        try {
                            const signRes = await params.hass.callWS<{ path: string }>({
                                type: 'auth/sign_path',
                                path: t.url,
                                expires: 86400,
                            });
                            if (signRes?.path) {
                                return { ...t, url: signRes.path };
                            }
                        } catch (e) {
                            console.warn('JellyHA: Failed to sign subtitle path', t.url, e);
                        }
                        return t;
                    })
                );
            } else {
                this._subtitleTracks = [];
            }

            this._loading = false;
            this._renderPortal();
            this._attachVideoMedia();
            this._activateDefaultSubtitle();
        } catch (err: any) {
            console.error('JellyHA: Failed to resolve media stream for browser playback', err);
            if (!this._open) return;
            this._loading = false;
            this._error = err?.message || 'Failed to resolve media stream';
            this._renderPortal();
        }
    }

    private _resolveAudioTracks(item: MediaItem): BrowserPlayerAudioTrack[] {
        if (item.type === 'Audio') return [];

        const audioStreams = (item.media_streams || []).filter(
            s => s.Type?.toLowerCase() === 'audio'
        );
        if (!audioStreams || audioStreams.length === 0) return [];

        const defaultStream = audioStreams.find(s => s.IsDefault) || audioStreams[0];

        return audioStreams.map((s, idx) => {
            const rawLang = (s.Language || '').trim().toLowerCase();
            const langInfo = LANG_NAMES[rawLang];
            const label = langInfo
                ? langInfo.name
                : (s.Title || s.DisplayTitle || (rawLang && rawLang !== 'und' ? rawLang.toUpperCase() : `Track ${idx + 1}`));
            const shortLang = langInfo
                ? langInfo.short
                : (rawLang && rawLang !== 'und' ? rawLang.slice(0, 3).toUpperCase() : `TR${idx + 1}`);

            let chLabel = '';
            if (s.Channels === 6) chLabel = '5.1';
            else if (s.Channels === 8) chLabel = '7.1';
            else if (s.Channels === 2) chLabel = 'Stereo';
            else if (s.Channels === 1) chLabel = 'Mono';
            else if (s.Channels) chLabel = `${s.Channels} ch`;

            const codecLabel = s.Codec ? s.Codec.toUpperCase() : '';
            const details = [chLabel, codecLabel].filter(Boolean).join(' • ');

            return {
                index: s.Index,
                label,
                shortLang,
                details,
                isDefault: defaultStream ? s.Index === defaultStream.Index : idx === 0,
            };
        });
    }

    private async _selectAudioTrack(index: number): Promise<void> {
        this._audioMenuOpen = false;
        if (index === this._selectedAudioIndex || !this._item) {
            this._renderPortal();
            return;
        }

        this._selectedAudioIndex = index;

        // If HLS instance already exposes multi-audio tracks in the manifest, switch directly
        if (this._hlsInstance && Array.isArray(this._hlsInstance.audioTracks) && this._hlsInstance.audioTracks.length > 1) {
            const hlsIdx = this._hlsInstance.audioTracks.findIndex((t: any) => t.id === index);
            if (hlsIdx !== -1) {
                this._hlsInstance.audioTrack = hlsIdx;
                this._renderPortal();
                return;
            }
        }

        const video = this._portalContainer?.querySelector('video') as HTMLVideoElement | null;
        const resumeTime = video ? (video.currentTime || 0) : 0;
        const wasPaused = video ? video.paused : false;

        // Terminate previous server session & HLS instance before starting new audio stream
        this._stopServerSession();

        try {
            const baseParams = this._lastParams || { hass: this.hass, item: this._item };
            const streamInfo = await this._resolveStream({
                ...baseParams,
                hass: this.hass,
                item: this._item,
                audioStreamIndex: index,
            });
            if (!this._open) {
                this._teardownActiveSession();
                return;
            }

            this._streamUrl = streamInfo.url;
            this._mimeType = streamInfo.mimeType;
            this._renderPortal();
            await this._attachVideoMedia(resumeTime, wasPaused);
            this._activateDefaultSubtitle();
        } catch (err: any) {
            console.error('JellyHA: Failed to switch audio track', err);
            this._renderPortal();
        }
    }

    private _resolveSubtitles(item: MediaItem, entryId: string, params: BrowserPlayerParams): BrowserPlayerSubtitleTrack[] {
        if (item.type === 'Audio') return [];

        const subStreams = (item.media_streams || []).filter(
            s => s.Type === 'Subtitle' && (s.IsExternal || !s.Codec || TEXT_SUBTITLE_CODECS.has(s.Codec.toLowerCase()))
        );

        if (!subStreams || subStreams.length === 0) return [];

        const mode = (params.subtitleMode || 'auto').toLowerCase();
        const priorityLangs = (params.subtitleLanguage || '')
            .split(',')
            .map(l => l.trim().toLowerCase())
            .filter(Boolean);

        let defaultIndex = -1;

        const findBest = (targetLang: string, forcedOnly = false) => {
            const matches = subStreams.filter(s => {
                if (forcedOnly && !s.IsForced) return false;
                return matchSubtitleLanguage(s.Language, s.DisplayTitle || s.Title, targetLang);
            });
            if (matches.length === 0) return undefined;
            // Prefer non-SDH / non-hearing-impaired tracks
            const nonSdh = matches.find(s => {
                const title = (s.DisplayTitle || s.Title || '').toLowerCase();
                return !s.IsHearingImpaired && !title.includes('sdh') && !title.includes('hearing impaired');
            });
            return nonSdh || matches[0];
        };

        if (mode === 'none') {
            defaultIndex = -1;
        } else if (mode === 'forced_only') {
            // Find forced track matching priority language or any forced track
            for (const lang of priorityLangs) {
                const match = findBest(lang, true);
                if (match) {
                    defaultIndex = match.Index;
                    break;
                }
            }
            if (defaultIndex === -1) {
                const anyForced = subStreams.find(s => s.IsForced);
                if (anyForced) defaultIndex = anyForced.Index;
            }
        } else {
            // Mode is 'auto' or 'custom'
            // 1. Try matching priority languages in order
            for (const lang of priorityLangs) {
                const match = findBest(lang);
                if (match) {
                    defaultIndex = match.Index;
                    break;
                }
            }

            // 2. If no match and mode === 'auto', try user's HA language
            if (defaultIndex === -1 && mode === 'auto') {
                const userLang = (params.hass?.language || '').split('-')[0].toLowerCase();
                if (userLang) {
                    const match = findBest(userLang);
                    if (match) defaultIndex = match.Index;
                }
            }

            // 3. If still no match and mode === 'auto', check for Jellyfin default track
            if (defaultIndex === -1 && mode === 'auto') {
                const defaultStream = subStreams.find(s => s.IsDefault);
                if (defaultStream) defaultIndex = defaultStream.Index;
            }
        }

        const msId = (item as any).media_source_id || (item as any).MediaSources?.[0]?.Id || item.id;
        return subStreams.map(s => {
            const rawLang = (s.Language || 'en').trim().toLowerCase();
            const cleanLang = rawLang.length === 3 ? (LANG_3_TO_2[rawLang] || rawLang) : rawLang;
            const label = s.DisplayTitle || s.Title || (cleanLang ? cleanLang.toUpperCase() : `Subtitle ${s.Index}`);
            const url = `/api/jellyha/subtitles/${entryId}/${item.id}/${s.Index}/stream.vtt?media_source_id=${encodeURIComponent(msId)}`;

            return {
                index: s.Index,
                label,
                lang: cleanLang,
                url,
                isDefault: s.Index === defaultIndex,
            };
        });
    }

    private _setupTextTrackListener(video: HTMLVideoElement): void {
        if ((video as any)._hasJellyHaTrackListener || !video.textTracks) return;
        (video as any)._hasJellyHaTrackListener = true;

        let lock = false;
        video.textTracks.addEventListener('change', () => {
            if (lock) return;
            lock = true;
            try {
                let showingCount = 0;
                for (let i = 0; i < video.textTracks.length; i++) {
                    const t = video.textTracks[i];
                    if (t.mode === 'showing') {
                        showingCount++;
                        if (showingCount > 1) {
                            t.mode = 'disabled';
                        }
                    }
                }
            } finally {
                lock = false;
            }
        });
    }

    private _activateDefaultSubtitle(): void {
        if (!this._portalContainer || !this._subtitleTracks || this._subtitleTracks.length === 0) return;
        const defaultTrack = this._subtitleTracks.find(t => t.isDefault);

        requestAnimationFrame(() => {
            const video = this._portalContainer?.querySelector('video') as HTMLVideoElement | null;
            if (!video || !video.textTracks) return;

            this._setupTextTrackListener(video);

            const targetId = defaultTrack ? `jellyha-track-${defaultTrack.index}` : null;
            let activated = false;
            for (let i = 0; i < video.textTracks.length; i++) {
                const t = video.textTracks[i];
                const isTarget = !!(targetId && (t.id ? t.id === targetId : t.label === defaultTrack?.label));
                if (isTarget && !activated) {
                    t.mode = 'showing';
                    activated = true;
                } else {
                    t.mode = 'disabled';
                }
            }
        });
    }

    private _stopServerSession(): void {
        // Destroy HLS instance if active
        if (this._hlsInstance) {
            try {
                this._hlsInstance.destroy();
            } catch (e) {
                console.debug('JellyHA: Error destroying HLS instance', e);
            }
            this._hlsInstance = undefined;
        }

        // Stop active transcode on the server if session was running
        if (this._hlsToken || this._playSessionId) {
            const token = this._hlsToken;
            const playSessionId = this._playSessionId;
            try {
                const res = this.hass?.callWS({
                    type: 'jellyha/stop_playback',
                    ...(token ? { token } : {}),
                    ...(playSessionId ? { play_session_id: playSessionId } : {}),
                });
                if (res && typeof (res as any).catch === 'function') {
                    (res as any).catch((e: any) => console.debug('JellyHA: Error terminating playback session', e));
                }
            } catch (e: any) {
                console.debug('JellyHA: Error terminating playback session', e);
            }
            this._hlsToken = undefined;
            this._playSessionId = undefined;
        }
        this._playMethod = 'DirectPlay';
    }

    private _teardownActiveSession(): void {
        this._stopServerSession();

        // Stop any running media
        if (this._portalContainer) {
            const video = this._portalContainer.querySelector('video') as HTMLVideoElement | null;
            if (video) {
                video.pause();
                video.src = '';
                video.load();
            }
            const audio = this._portalContainer.querySelector('audio') as HTMLAudioElement | null;
            if (audio) {
                audio.pause();
                audio.src = '';
                audio.load();
            }
        }
    }

    private _stopEpgTickTimer(): void {
        if (this._epgTickTimer !== null) {
            globalThis.clearInterval(this._epgTickTimer);
            this._epgTickTimer = null;
        }
    }

    public close = () => {
        this._open = false;
        this._loading = false;
        this._error = undefined;
        this._audioMenuOpen = false;
        this._stopEpgTickTimer();

        this._teardownActiveSession();

        this._streamUrl = undefined;
        this._subtitleTracks = [];
        this._audioTracks = [];
        this._selectedAudioIndex = undefined;
        this._item = undefined;
        this._liveTvChannel = undefined;
        this._renderPortal();
    };

    private async _attachVideoMedia(resumeTime = 0, wasPaused = false): Promise<void> {
        if (!this._portalContainer || !this._streamUrl || this._item?.type === 'Audio') return;

        const video = this._portalContainer.querySelector('video') as HTMLVideoElement | null;
        if (!video) return;

        const isHls = this._streamUrl.includes('.m3u8') || this._mimeType === 'application/x-mpegURL' || this._mimeType === 'application/vnd.apple.mpegurl';

        if (isHls) {
            // Native HLS check (e.g. Safari / iOS)
            if (typeof video.canPlayType === 'function' && video.canPlayType('application/vnd.apple.mpegurl')) {
                video.src = this._streamUrl;
                if (resumeTime > 0 && typeof video.addEventListener === 'function') {
                    video.addEventListener(
                        'loadedmetadata',
                        () => {
                            try {
                                video.currentTime = resumeTime;
                            } catch (e) {
                                console.debug('JellyHA: Could not seek native HLS stream', e);
                            }
                            if (!wasPaused) video.play().catch(() => {});
                        },
                        { once: true }
                    );
                }
                return;
            }

            // Chromium / Firefox / Edge via hls.js dynamic import
            try {
                const HlsModule = await import('hls.js');
                const Hls = HlsModule.default || HlsModule;
                if (Hls.isSupported()) {
                    if (this._hlsInstance) {
                        this._hlsInstance.destroy();
                    }
                    const hls = new Hls({
                        enableWorker: true,
                        lowLatencyMode: true,
                        ...(resumeTime > 0 ? { startPosition: resumeTime } : {}),
                    });
                    this._hlsInstance = hls;
                    hls.loadSource(this._streamUrl);
                    hls.attachMedia(video);
                    hls.on(Hls.Events.MANIFEST_PARSED, () => {
                        if (resumeTime > 0) {
                            try {
                                video.currentTime = resumeTime;
                            } catch (e) {
                                console.debug('JellyHA: Could not seek HLS stream on manifest parsed', e);
                            }
                        }
                        if (!wasPaused) {
                            video.play().catch(() => {});
                        }
                        this._activateDefaultSubtitle();
                    });
                    let networkRetries = 0;
                    hls.on(Hls.Events.ERROR, (_event: any, data: any) => {
                        if (data.fatal) {
                            console.error('JellyHA: Hls fatal error', data);
                            switch (data.type) {
                                case Hls.ErrorTypes.NETWORK_ERROR:
                                    networkRetries += 1;
                                    if (networkRetries <= 2) {
                                        hls.startLoad();
                                    } else {
                                        hls.destroy();
                                        const code = data?.response?.code;
                                        this._error = code
                                            ? `Stream unavailable (HTTP ${code})`
                                            : 'Stream unavailable — Jellyfin failed to open this channel';
                                        this._renderPortal();
                                    }
                                    break;
                                case Hls.ErrorTypes.MEDIA_ERROR:
                                    hls.recoverMediaError();
                                    break;
                                default:
                                    hls.destroy();
                                    this._error = 'Playback failed';
                                    this._renderPortal();
                                    break;
                            }
                        }
                    });
                } else {
                    video.src = this._streamUrl;
                }
            } catch (e) {
                console.error('JellyHA: Error loading hls.js', e);
                video.src = this._streamUrl;
            }
        } else if (resumeTime > 0) {
            video.src = this._streamUrl;
            if (typeof video.addEventListener === 'function') {
                video.addEventListener(
                    'loadedmetadata',
                    () => {
                        try {
                            video.currentTime = resumeTime;
                        } catch (e) {
                            console.debug('JellyHA: Could not seek direct stream', e);
                        }
                        if (!wasPaused) video.play().catch(() => {});
                    },
                    { once: true }
                );
            }
        }
    }

    private async _resolveStream(params: BrowserPlayerParams): Promise<{ url: string; mimeType: string }> {
        const item = params.item;
        const hass = params.hass;

        // 1. Determine config entry ID
        let entryId = params.configEntryId || item.config_entry_id || (item as any).entry_id;
        if (!entryId && params.serverEntityId && hass.states[params.serverEntityId]) {
            entryId = hass.states[params.serverEntityId]?.attributes?.config_entry_id;
        }
        if (!entryId) {
            const foundEntity = Object.values(hass.states).find(
                (s: any) => s?.entity_id?.startsWith('sensor.jellyha') && s?.attributes?.config_entry_id
            );
            if (foundEntity) {
                entryId = (foundEntity.attributes as any)?.config_entry_id;
            }
        }

        let resolvedUrl: string | undefined;
        let mime = item.type === 'Audio' ? 'audio/mp4' : 'video/mp4';

        // 2. Resolve via jellyha/resolve_playback WebSocket command (PlaybackInfo driven)
        try {
            const res = await hass.callWS<{
                play_method: 'DirectPlay' | 'Transcode';
                url: string;
                mime_type?: string;
                play_session_id?: string;
                token?: string;
            }>({
                type: 'jellyha/resolve_playback',
                item_id: item.id,
                ...(entryId ? { config_entry_id: entryId } : {}),
                ...(params.serverEntityId ? { server_entity_id: params.serverEntityId } : {}),
                ...(params.audioStreamIndex !== undefined ? { audio_stream_index: params.audioStreamIndex } : {}),
            });
            if (res?.url) {
                this._playMethod = res.play_method || 'DirectPlay';
                this._playSessionId = res.play_session_id;
                this._hlsToken = res.token;
                return { url: res.url, mimeType: res.mime_type || mime };
            }
        } catch (wsErr) {
            console.warn('JellyHA: WebSocket jellyha/resolve_playback failed, falling back', wsErr);
        }

        // 3. Fallback: Home Assistant media_source WebSocket command (Media Browser parity)
        if (entryId) {
            let category = 'video';
            if (item.type === 'Movie') category = 'movie';
            else if (item.type === 'Episode') category = 'episode';
            else if (item.type === 'Series') category = 'series';
            else if (item.type === 'Season') category = 'season';
            else if (item.type === 'Audio') category = 'track';

            const mediaContentId = `media-source://jellyha/${entryId}/${category}/${item.id}`;
            try {
                const res = await hass.callWS<{ url: string; mime_type?: string }>({
                    type: 'media_source/resolve_media',
                    media_content_id: mediaContentId,
                });
                if (res?.url) {
                    resolvedUrl = res.url;
                    if (res.mime_type) mime = res.mime_type;
                    this._playMethod = 'DirectPlay';
                }
            } catch (wsErr) {
                console.warn('JellyHA: WebSocket media_source/resolve_media failed, trying direct proxy route', wsErr);
            }
        }

        // 4. Fallback: Directly use authenticated JellyHA stream proxy endpoint
        if (!resolvedUrl && entryId) {
            const mediaType = item.type === 'Audio' ? 'Audio' : 'Videos';
            resolvedUrl = `/api/jellyha/stream/${entryId}/${item.id}?media_type=${mediaType}`;
            this._playMethod = 'DirectPlay';
        }

        if (!resolvedUrl) {
            throw new Error('Unable to determine Jellyfin media stream endpoint.');
        }

        return { url: resolvedUrl, mimeType: mime };
    }

    private _ensurePortal(): void {
        if (!this._portalContainer) {
            this._portalContainer = document.createElement('div');
            this._portalContainer.id = 'jellyha-browser-player-portal';
            document.body.appendChild(this._portalContainer);
        }
    }

    private _destroyPortal(): void {
        if (this._portalContainer) {
            this._portalContainer.remove();
            this._portalContainer = null;
        }
    }

    private _getPortalStyles(): TemplateResult {
        return html`
        <style>
            .jellyha-player-scrim {
                position: fixed;
                inset: 0;
                z-index: 100000;
                background: rgba(0, 0, 0, 0.45);
                backdrop-filter: blur(3px);
                -webkit-backdrop-filter: blur(3px);
                display: flex;
                align-items: center;
                justify-content: center;
                padding: 16px;
                box-sizing: border-box;
                animation: jellyhaFadeIn 0.2s ease-out;
            }

            @keyframes jellyhaFadeIn {
                from { opacity: 0; }
                to { opacity: 1; }
            }

            @keyframes jellyhaScaleIn {
                from { transform: scale(0.96); opacity: 0; }
                to { transform: scale(1); opacity: 1; }
            }

            .jellyha-player-surface {
                position: relative;
                display: flex;
                flex-direction: column;
                background: #14161f;
                color: #ffffff;
                box-sizing: border-box;
                border-radius: 20px;
                border: var(--ha-card-border, var(--ha-card-border-width, 1px) solid var(--ha-card-border-color, var(--divider-color, rgba(255, 255, 255, 0.14))));
                box-shadow: 0 24px 72px rgba(0, 0, 0, 0.85);
                width: min(960px, 95vw);
                max-height: min(92vh, 880px);
                overflow: hidden;
                animation: jellyhaScaleIn 0.22s cubic-bezier(0.16, 1, 0.3, 1);
            }

            .jellyha-player-header {
                position: relative;
                z-index: 30;
                display: flex;
                align-items: center;
                justify-content: space-between;
                padding: 14px 20px;
                background: rgba(255, 255, 255, 0.03);
                border-bottom: 1px solid rgba(255, 255, 255, 0.08);
                gap: 12px;
            }

            .jellyha-player-title-wrap {
                display: flex;
                flex-direction: column;
                min-width: 0;
            }

            .jellyha-player-subtitle {
                font-size: 0.78rem;
                font-weight: 600;
                text-transform: uppercase;
                letter-spacing: 0.04em;
                color: #03a9f4;
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
            }

            .jellyha-player-title {
                font-size: 1.05rem;
                font-weight: 700;
                color: #ffffff;
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
            }

            .jellyha-player-header-actions {
                display: flex;
                align-items: center;
                gap: 10px;
                flex-shrink: 0;
            }

            .jellyha-player-audio-selector {
                position: relative;
                display: flex;
                align-items: center;
            }

            .jellyha-player-audio-btn {
                background: rgba(255, 255, 255, 0.1);
                backdrop-filter: blur(8px);
                -webkit-backdrop-filter: blur(8px);
                border: 1px solid rgba(255, 255, 255, 0.2);
                border-radius: 17px;
                height: 34px;
                padding: 0 12px;
                display: flex;
                align-items: center;
                gap: 6px;
                cursor: pointer;
                color: #ffffff;
                font-size: 0.8rem;
                font-weight: 600;
                letter-spacing: 0.03em;
                transition: all 0.2s ease;
            }

            .jellyha-player-audio-btn:hover:not(:disabled),
            .jellyha-player-audio-btn.active {
                background: rgba(3, 169, 244, 0.22);
                border-color: rgba(3, 169, 244, 0.65);
            }

            .jellyha-player-audio-btn:disabled {
                cursor: default;
                opacity: 0.85;
            }

            .jellyha-audio-chevron {
                transition: transform 0.2s ease;
            }

            .jellyha-player-audio-btn.active .jellyha-audio-chevron {
                transform: rotate(180deg);
            }

            .jellyha-player-audio-menu {
                position: absolute;
                top: calc(100% + 8px);
                right: 0;
                z-index: 50;
                background: #202124;
                border: 1px solid rgba(255, 255, 255, 0.15);
                border-radius: 12px;
                box-shadow: 0 12px 32px rgba(0, 0, 0, 0.75);
                padding: 6px 0;
                min-width: 220px;
                max-height: 260px;
                overflow-y: auto;
                display: flex;
                flex-direction: column;
            }

            .jellyha-audio-menu-header {
                font-size: 0.7rem;
                font-weight: 700;
                text-transform: uppercase;
                letter-spacing: 0.06em;
                color: rgba(255, 255, 255, 0.55);
                padding: 6px 14px 8px;
                border-bottom: 1px solid rgba(255, 255, 255, 0.08);
                margin-bottom: 4px;
            }

            .jellyha-audio-menu-item {
                background: transparent;
                border: none;
                width: 100%;
                text-align: left;
                padding: 8px 14px;
                display: flex;
                align-items: center;
                gap: 10px;
                cursor: pointer;
                color: #ffffff;
                transition: background 0.15s ease;
            }

            .jellyha-audio-menu-item:hover {
                background: rgba(255, 255, 255, 0.08);
            }

            .jellyha-audio-menu-item.selected {
                color: #03a9f4;
                background: rgba(3, 169, 244, 0.12);
            }

            .jellyha-audio-item-icon {
                flex-shrink: 0;
                opacity: 0.85;
            }

            .jellyha-audio-menu-item.selected .jellyha-audio-item-icon {
                color: #03a9f4;
                opacity: 1;
            }

            .jellyha-audio-item-info {
                display: flex;
                flex-direction: column;
                min-width: 0;
            }

            .jellyha-audio-item-title {
                font-size: 0.88rem;
                font-weight: 600;
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
            }

            .jellyha-audio-item-details {
                font-size: 0.73rem;
                color: rgba(255, 255, 255, 0.6);
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
            }

            .jellyha-player-close-btn {
                background: rgba(255, 255, 255, 0.1);
                backdrop-filter: blur(8px);
                -webkit-backdrop-filter: blur(8px);
                border: 1px solid rgba(255, 255, 255, 0.2);
                border-radius: 50%;
                width: 34px;
                height: 34px;
                display: flex;
                align-items: center;
                justify-content: center;
                cursor: pointer;
                color: #ffffff;
                transition: all 0.2s ease;
                padding: 0;
                flex-shrink: 0;
            }

            .jellyha-player-close-btn:hover {
                background: rgba(255, 255, 255, 0.2);
                transform: scale(1.06);
            }

            .jellyha-player-content {
                display: flex;
                flex-direction: column;
                align-items: center;
                justify-content: center;
                padding: 0;
                background: #000000;
                min-height: 240px;
            }

            .jellyha-player-video {
                width: 100%;
                max-height: min(78vh, 640px);
                aspect-ratio: 16/9;
                background: #000000;
                outline: none;
                display: block;
            }

            .jellyha-player-audio-wrap {
                display: flex;
                flex-direction: column;
                align-items: center;
                justify-content: center;
                padding: 32px 24px;
                width: 100%;
                box-sizing: border-box;
                gap: 20px;
                background: linear-gradient(180deg, #181b28 0%, #10121a 100%);
            }

            .jellyha-player-audio-poster {
                width: 140px;
                height: 140px;
                border-radius: 16px;
                object-fit: cover;
                box-shadow: 0 12px 32px rgba(0, 0, 0, 0.6);
            }

            .jellyha-player-audio {
                width: min(500px, 90%);
                outline: none;
            }

            .jellyha-player-loading,
            .jellyha-player-error {
                display: flex;
                flex-direction: column;
                align-items: center;
                justify-content: center;
                padding: 48px 24px;
                gap: 16px;
                color: rgba(255, 255, 255, 0.85);
                text-align: center;
            }

            .jellyha-spinner {
                width: 36px;
                height: 36px;
                border: 3px solid rgba(255, 255, 255, 0.15);
                border-top-color: #03a9f4;
                border-radius: 50%;
                animation: jellyhaSpin 0.8s linear infinite;
            }

            @keyframes jellyhaSpin {
                to { transform: rotate(360deg); }
            }

            .jellyha-epg-footer {
                padding: 12px 20px 14px;
                background: rgba(255, 255, 255, 0.03);
                border-top: 1px solid rgba(255, 255, 255, 0.08);
                display: flex;
                flex-direction: column;
                gap: 8px;
            }

            .jellyha-epg-now-row {
                display: flex;
                align-items: center;
                justify-content: space-between;
                gap: 12px;
                flex-wrap: wrap;
            }

            .jellyha-epg-now-left {
                display: flex;
                align-items: center;
                gap: 8px;
                min-width: 0;
                flex: 1;
            }

            .jellyha-epg-live-pill {
                display: inline-flex;
                align-items: center;
                gap: 5px;
                font-size: 0.68rem;
                font-weight: 700;
                letter-spacing: 0.06em;
                padding: 2px 7px;
                border-radius: 999px;
                background: rgba(229, 57, 53, 0.22);
                color: #ff6b6b;
                border: 1px solid rgba(229, 57, 53, 0.4);
                flex-shrink: 0;
            }

            .jellyha-epg-live-dot {
                width: 6px;
                height: 6px;
                border-radius: 50%;
                background: #ff5252;
                box-shadow: 0 0 6px #ff5252;
            }

            .jellyha-epg-now-title {
                font-size: 0.92rem;
                font-weight: 600;
                color: #ffffff;
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
            }

            .jellyha-epg-time-range {
                font-size: 0.78rem;
                color: rgba(255, 255, 255, 0.65);
                white-space: nowrap;
                flex-shrink: 0;
            }

            .jellyha-epg-progress-row {
                display: flex;
                align-items: center;
                gap: 10px;
            }

            .jellyha-epg-progress-track {
                flex: 1;
                height: 5px;
                border-radius: 999px;
                background: rgba(255, 255, 255, 0.14);
                overflow: hidden;
            }

            .jellyha-epg-progress-fill {
                height: 100%;
                border-radius: 999px;
                background: linear-gradient(90deg, #03a9f4, #29b6f6);
                transition: width 0.3s ease;
            }

            .jellyha-epg-remaining {
                font-size: 0.74rem;
                font-weight: 600;
                color: rgba(255, 255, 255, 0.7);
                white-space: nowrap;
            }

            .jellyha-epg-overview {
                font-size: 0.8rem;
                line-height: 1.38;
                color: rgba(255, 255, 255, 0.68);
                display: -webkit-box;
                -webkit-line-clamp: 2;
                -webkit-box-orient: vertical;
                overflow: hidden;
            }

            .jellyha-epg-timeline {
                display: flex;
                align-items: center;
                gap: 8px;
                overflow-x: auto;
                padding-top: 2px;
                scrollbar-width: none;
            }

            .jellyha-epg-timeline::-webkit-scrollbar {
                display: none;
            }

            .jellyha-epg-upnext-label {
                font-size: 0.7rem;
                font-weight: 700;
                text-transform: uppercase;
                letter-spacing: 0.05em;
                color: rgba(255, 255, 255, 0.5);
                flex-shrink: 0;
            }

            .jellyha-epg-slot {
                display: inline-flex;
                align-items: center;
                gap: 6px;
                padding: 4px 10px;
                border-radius: 999px;
                background: rgba(255, 255, 255, 0.07);
                border: 1px solid rgba(255, 255, 255, 0.1);
                font-size: 0.76rem;
                color: rgba(255, 255, 255, 0.88);
                white-space: nowrap;
                flex-shrink: 0;
            }

            .jellyha-epg-slot-time {
                font-weight: 700;
                color: #4fc3f7;
            }
        </style>
        `;
    }

    private _renderPortal(): void {
        if (!this._portalContainer) return;

        if (!this._open) {
            render(html``, this._portalContainer);
            return;
        }

        const item = this._item;
        const isAudio = item?.type === 'Audio';

        let subtitleText = '';
        let titleText = item?.name || 'Playing Media';

        if (this._liveTvChannel) {
            const numPrefix = this._liveTvChannel.number ? `#${this._liveTvChannel.number} · ` : '';
            subtitleText = `LIVE · ${numPrefix}${this._liveTvChannel.name}`;
            titleText = this._liveTvChannel.current_program?.name || this._liveTvChannel.name;
        } else if (item?.type === 'Episode') {
            subtitleText = item.series_name || '';
            const epNum = item.season != null && item.episode != null ? `S${item.season}:E${item.episode} • ` : '';
            titleText = `${epNum}${item.name || 'Episode'}`;
        } else if (item?.type === 'Movie' && item?.year) {
            subtitleText = `${item.year}`;
        } else if (isAudio && item?.artist_name) {
            subtitleText = item.artist_name;
        }

        const activeAudio = this._audioTracks.find(t => t.index === this._selectedAudioIndex) || this._audioTracks[0];

        const portalTemplate = html`
            ${this._getPortalStyles()}
            <div class="jellyha-player-scrim" @click=${this.close}>
                <div
                    class="jellyha-player-surface"
                    @click=${(e: Event) => {
                        e.stopPropagation();
                        if (this._audioMenuOpen) {
                            this._audioMenuOpen = false;
                            this._renderPortal();
                        }
                    }}
                >
                    <div class="jellyha-player-header">
                        <div class="jellyha-player-title-wrap">
                            ${subtitleText ? html`<span class="jellyha-player-subtitle">${subtitleText}</span>` : nothing}
                            <span class="jellyha-player-title" title="${titleText}">${titleText}</span>
                        </div>
                        <div class="jellyha-player-header-actions">
                            ${!this._loading && !this._error && !isAudio && this._audioTracks.length > 0 ? html`
                                <div class="jellyha-player-audio-selector">
                                    <button
                                        class="jellyha-player-audio-btn ${this._audioMenuOpen ? 'active' : ''}"
                                        @click=${(e: Event) => {
                                            e.stopPropagation();
                                            if (this._audioTracks.length > 1) {
                                                this._audioMenuOpen = !this._audioMenuOpen;
                                                this._renderPortal();
                                            }
                                        }}
                                        aria-label="Audio track"
                                        title="${activeAudio ? `${activeAudio.label}${activeAudio.details ? ` (${activeAudio.details})` : ''}` : 'Audio track'}"
                                        ?disabled=${this._audioTracks.length <= 1}
                                    >
                                        <ha-icon icon="mdi:headphones" style="--mdc-icon-size: 18px;"></ha-icon>
                                        <span>${activeAudio?.shortLang || 'AUD'}</span>
                                        ${this._audioTracks.length > 1 ? html`
                                            <ha-icon icon="mdi:chevron-down" class="jellyha-audio-chevron" style="--mdc-icon-size: 16px;"></ha-icon>
                                        ` : nothing}
                                    </button>
                                    ${this._audioMenuOpen && this._audioTracks.length > 1 ? html`
                                        <div class="jellyha-player-audio-menu" @click=${(e: Event) => e.stopPropagation()}>
                                            <div class="jellyha-audio-menu-header">Audio Track</div>
                                            ${this._audioTracks.map(track => {
                                                const isSelected = track.index === this._selectedAudioIndex;
                                                return html`
                                                    <button
                                                        class="jellyha-audio-menu-item ${isSelected ? 'selected' : ''}"
                                                        @click=${() => this._selectAudioTrack(track.index)}
                                                    >
                                                        <ha-icon
                                                            icon="${isSelected ? 'mdi:check' : 'mdi:volume-high'}"
                                                            class="jellyha-audio-item-icon"
                                                            style="--mdc-icon-size: 18px;"
                                                        ></ha-icon>
                                                        <div class="jellyha-audio-item-info">
                                                            <span class="jellyha-audio-item-title">${track.label}</span>
                                                            ${track.details ? html`<span class="jellyha-audio-item-details">${track.details}</span>` : nothing}
                                                        </div>
                                                    </button>
                                                `;
                                            })}
                                        </div>
                                    ` : nothing}
                                </div>
                            ` : nothing}
                            <button class="jellyha-player-close-btn" @click=${this.close} aria-label="Close" title="Close">
                                <ha-icon icon="mdi:close"></ha-icon>
                            </button>
                        </div>
                    </div>

                    <div class="jellyha-player-content">
                        ${this._loading ? html`
                            <div class="jellyha-player-loading">
                                <div class="jellyha-spinner"></div>
                                <span>Loading stream...</span>
                            </div>
                        ` : this._error ? html`
                            <div class="jellyha-player-error">
                                <ha-icon icon="mdi:alert-circle-outline" style="--mdc-icon-size: 40px; color: #ff5252;"></ha-icon>
                                <span>${this._error}</span>
                            </div>
                        ` : isAudio ? html`
                            <div class="jellyha-player-audio-wrap">
                                ${item?.poster_url ? html`
                                    <img class="jellyha-player-audio-poster" src="${item.poster_url}" alt="" />
                                ` : nothing}
                                <audio class="jellyha-player-audio" controls autoplay>
                                    <source src="${this._streamUrl}" type="${this._mimeType}">
                                    Audio format not supported.
                                </audio>
                            </div>
                        ` : html`
                            <video class="jellyha-player-video" controls autoplay playsinline crossorigin="anonymous" @loadedmetadata=${() => this._activateDefaultSubtitle()}>
                                ${!this._streamUrl?.includes('.m3u8') && this._mimeType !== 'application/x-mpegURL' && this._mimeType !== 'application/vnd.apple.mpegurl' ? html`
                                    <source src="${this._streamUrl}" type="${this._mimeType}">
                                ` : nothing}
                                ${this._subtitleTracks.map(track => html`
                                    <track
                                        id="jellyha-track-${track.index}"
                                        kind="subtitles"
                                        label="${track.label}"
                                        srclang="${track.lang}"
                                        src="${track.url}"
                                    >
                                `)}
                                Video format not supported.
                            </video>
                        `}
                    </div>
                    ${this._renderLiveTvEpgFooter()}
                </div>
            </div>
        `;

        render(portalTemplate, this._portalContainer);
    }

    private _formatEpgTime(iso: string | null | undefined): string {
        if (!iso) return '';
        const ms = Date.parse(iso);
        if (!Number.isFinite(ms)) return '';
        const locale = this.hass?.locale?.language || this.hass?.language;
        try {
            return new Date(ms).toLocaleTimeString(locale || undefined, {
                hour: '2-digit',
                minute: '2-digit',
            });
        } catch {
            return '';
        }
    }

    private _renderLiveTvEpgFooter(): TemplateResult | typeof nothing {
        const ch = this._liveTvChannel;
        if (!ch) return nothing;
        const curr = ch.current_program;
        const upcoming: LiveTvProgram[] =
            Array.isArray(ch.upcoming) && ch.upcoming.length > 0
                ? ch.upcoming
                : ch.next_program
                    ? [ch.next_program]
                    : [];

        if (!curr && upcoming.length === 0) return nothing;

        let progressPct: number | null = null;
        let remainingMins: number | null = null;
        if (curr?.start_date && curr?.end_date) {
            const startMs = Date.parse(curr.start_date);
            const endMs = Date.parse(curr.end_date);
            const nowMs = Date.now();
            if (Number.isFinite(startMs) && Number.isFinite(endMs) && endMs > startMs) {
                const total = endMs - startMs;
                const elapsed = Math.max(0, Math.min(total, nowMs - startMs));
                progressPct = Math.round((elapsed / total) * 100);
                remainingMins = Math.max(0, Math.ceil((endMs - nowMs) / 60000));
            }
        }

        const startStr = this._formatEpgTime(curr?.start_date);
        const endStr = this._formatEpgTime(curr?.end_date);

        return html`
            <div class="jellyha-epg-footer">
                ${curr
                    ? html`
                        <div class="jellyha-epg-now-row">
                            <div class="jellyha-epg-now-left">
                                <span class="jellyha-epg-live-pill">
                                    <span class="jellyha-epg-live-dot"></span>
                                    ON NOW
                                </span>
                                <span class="jellyha-epg-now-title">${curr.name}</span>
                            </div>
                            ${startStr && endStr
                                ? html`<span class="jellyha-epg-time-range">${startStr} – ${endStr}</span>`
                                : nothing}
                        </div>
                        ${progressPct !== null
                            ? html`
                                <div class="jellyha-epg-progress-row">
                                    <div class="jellyha-epg-progress-track">
                                        <div
                                            class="jellyha-epg-progress-fill"
                                            style="width: ${progressPct}%"
                                        ></div>
                                    </div>
                                    <span class="jellyha-epg-remaining">${remainingMins}m left</span>
                                </div>
                            `
                            : nothing}
                        ${curr.overview
                            ? html`<div class="jellyha-epg-overview">${curr.overview}</div>`
                            : nothing}
                    `
                    : nothing}

                ${upcoming.length > 0
                    ? html`
                        <div class="jellyha-epg-timeline">
                            <span class="jellyha-epg-upnext-label">Up Next</span>
                            ${upcoming.slice(0, 3).map((prog) => {
                                const t = this._formatEpgTime(prog.start_date);
                                return html`
                                    <span class="jellyha-epg-slot">
                                        ${t ? html`<span class="jellyha-epg-slot-time">${t}</span>` : nothing}
                                        <span>${prog.name}</span>
                                    </span>
                                `;
                            })}
                        </div>
                    `
                    : nothing}
            </div>
        `;
    }

    protected render(): TemplateResult | typeof nothing {
        return nothing;
    }
}

// Global helper for opening the browser player
let _globalPlayerInstance: JellyHABrowserPlayer | null = null;

export async function showJellyHABrowserPlayer(params: BrowserPlayerParams): Promise<void> {
    if (!_globalPlayerInstance || !document.body.contains(_globalPlayerInstance)) {
        _globalPlayerInstance = document.createElement('jellyha-browser-player') as JellyHABrowserPlayer;
        document.body.appendChild(_globalPlayerInstance);
    }
    await _globalPlayerInstance.play(params);
}

declare global {
    interface HTMLElementTagNameMap {
        'jellyha-browser-player': JellyHABrowserPlayer;
    }
}
