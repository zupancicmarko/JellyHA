/**
 * Type definitions for JellyHA Library Card
 */

// Home Assistant types
export interface HomeAssistant {
    states: Record<string, HassEntity>;
    language: string;
    themes?: {
        darkMode: boolean;
        selectedTheme?: string;
    };
    user?: {
        id: string;
        name?: string;
        is_admin?: boolean;
    };
    callService: (domain: string, service: string, data?: Record<string, unknown>, target?: Record<string, unknown>) => Promise<any>;
    callWS: <T>(msg: Record<string, unknown>) => Promise<T>;
    locale?: {
        language: string;
        number_format?: string;
        time_format?: string;
    };
}

export interface HassEntity {
    entity_id: string;
    state: string;
    attributes: Record<string, unknown>;
    last_changed: string;
    last_updated: string;
}

export interface LovelaceCard extends HTMLElement {
    hass?: HomeAssistant;
    setConfig(config: LovelaceCardConfig): void;
    getCardSize?(): number;
}

export interface LovelaceCardConfig {
    type: string;
    [key: string]: unknown;
}

export interface MediaStreamInfo {
    Type: 'Video' | 'Audio' | 'Subtitle' | string;
    Index: number;
    Codec?: string;
    Language?: string;
    DisplayTitle?: string;
    Title?: string;
    IsForced?: boolean;
    IsDefault?: boolean;
    IsExternal?: boolean;
    IsHearingImpaired?: boolean;
    DeliveryUrl?: string;
    Width?: number;
    Height?: number;
    Channels?: number;
    VideoRangeType?: string;
    VideoRange?: string;
    ColorTransfer?: string;
    DvProfile?: number | string | null;
    [key: string]: any;
}

export interface MediaItem {
    id: string;
    name: string;
    type: 'Movie' | 'Series' | 'Episode' | string;
    year?: number;
    runtime_minutes?: number;
    genres: string[];
    rating?: number;
    rating_imdb?: string;
    rating_tmdb?: string;
    description?: string;
    tagline?: string;
    poster_url: string;
    series_poster_url?: string;
    backdrop_url: string;
    date_added: string;
    jellyfin_url: string;
    is_played?: boolean;
    unplayed_count?: number;
    is_favorite?: boolean;
    dynamic_range?: string;
    video_range?: string;
    video_range_type?: string;
    media_streams?: MediaStreamInfo[];
    official_rating?: string;
    season?: number;
    episode?: number;
    trailer_url?: string;
    last_played_date?: string;
    series_name?: string;
    series_id?: string;
    entry_id?: string;
    config_entry_id?: string;
    season_name?: string;
    index_number?: number;
    community_rating?: number;
    overview?: string;
    total_episodes?: number;
    video_codec?: string;
    video_bit_depth?: number;
    dv_profile?: number;
    artist_name?: string;
    album_artist?: string;
    album?: string;
    path?: string;
    filepath?: string;
}

export interface PlayTarget {
    type: 'cast' | 'script' | 'browser' | 'play-browser' | 'client';
    name?: string;               // Display label (e.g. "Play on Apple TV")
    icon?: string;               // Optional icon (default: mdi:cast for cast, mdi:play for script, mdi:monitor for browser, mdi:television-play for client)
    device?: string;             // media_player entity_id (for type: 'cast' or 'client')
    service?: string;            // script/service entity_id (for type: 'script')
    service_data?: Record<string, any>; // Optional additional payload passed to script
    show_entity_name?: boolean;  // Whether to display entity/device ID subtitle (default: true)
    show_entity?: boolean;       // Alias for show_entity_name
}

export type NowPlayingMetadataField = 'year' | 'runtime' | 'rating' | 'genres';
export type NowPlayingSessionField = 'user' | 'device' | 'client';
export type LibraryMetadataField = 'year' | 'runtime' | 'date_added' | 'rating' | 'genres';

export interface JellyHALibraryCardConfig extends LovelaceCardConfig {
    metadata_items?: LibraryMetadataField[];
    entity: string;
    title?: string;
    layout?: 'carousel' | 'grid' | 'list' | 'featured';
    media_type?: 'movies' | 'series' | 'next_up' | 'both';
    tv_content?: 'series' | 'episodes';
    items_per_page?: number;
    max_pages?: number;
    auto_swipe_interval?: number; // seconds, 0 = disabled
    columns?: number;
    rows?: number;
    show_title?: boolean;
    show_subtitle?: boolean;
    show_year?: boolean;
    show_runtime?: boolean;
    show_ratings?: boolean;
    show_media_type_badge?: boolean;
    show_description_on_hover?: boolean;
    show_genres?: boolean;
    show_date_added?: boolean;
    show_watched_status?: boolean;
    enable_pagination?: boolean;
    show_pagination_dots?: boolean;
    metadata_position?: 'above' | 'below';
    show_card_backdrop?: boolean;
    featured_queue_backdrop?: boolean;
    show_spotlight?: boolean;
    rating_source?: 'auto' | 'imdb' | 'tmdb';
    new_badge_days?: number;
    horizontal_alignment?: 'left' | 'center';
    click_action?: 'jellyfin' | 'more-info' | 'cast' | 'trailer' | 'call-service' | 'play-browser' | 'play-client' | 'none';
    hold_action?: 'jellyfin' | 'more-info' | 'cast' | 'trailer' | 'call-service' | 'play-browser' | 'play-client' | 'none';
    double_tap_action?: 'jellyfin' | 'more-info' | 'cast' | 'trailer' | 'call-service' | 'play-browser' | 'play-client' | 'none';
    click_service?: string;
    click_service_data?: Record<string, any>;
    hold_service?: string;
    hold_service_data?: Record<string, any>;
    double_tap_service?: string;
    double_tap_service_data?: Record<string, any>;
    service?: string;
    service_data?: Record<string, any>;
    default_cast_device?: string;
    default_client_device?: string;
    click_subtitle_mode?: 'auto' | 'none' | 'forced_only' | 'custom';
    click_subtitle_language?: string;
    hold_subtitle_mode?: 'auto' | 'none' | 'forced_only' | 'custom';
    hold_subtitle_language?: string;
    double_tap_subtitle_mode?: 'auto' | 'none' | 'forced_only' | 'custom';
    double_tap_subtitle_language?: string;
    subtitle_mode?: 'auto' | 'none' | 'forced_only' | 'custom';
    subtitle_language?: string;
    show_now_playing?: boolean;
    image_quality?: number;
    image_height?: number;
    theme?: 'auto' | 'light' | 'dark';
    filter_favorites?: boolean;
    status_filter?: 'all' | 'watched' | 'unwatched';
    filter_newly_added?: boolean;
    use_series_image?: boolean;
    show_search?: boolean;
    show_roulette?: boolean;
    roulette_style?: 'button' | 'tile';
    sort_option?: 'date_added_asc' | 'date_added_desc' | 'title_asc' | 'title_desc' | 'year_asc' | 'year_desc' | 'last_played_asc' | 'last_played_desc';
    enable_custom_play_actions?: boolean;
    modal_play_actions?: PlayTarget[];
    enable_browser_player?: boolean;
    modal_service?: string;
    modal_service_data?: Record<string, any>;
    show_entity_name?: boolean;
    show_modal_entity_name?: boolean;
}

export interface SensorData {
    // items: MediaItem[]; // Removed in favor of WebSocket
    entry_id: string;
    count: number;
    server_name: string;
    last_updated: string;
}

export interface NowPlayingSensorData {
    user_id: string;
    user_name?: string;
    session_id?: string;
    device_name?: string;
    client?: string;
    item_id?: string;
    title?: string;
    series_title?: string;
    season?: number;
    episode?: number;
    year?: number;
    progress_percent?: number;
    position_ticks?: number;
    duration_ticks?: number;
    image_url?: string;
    series_image_url?: string;
    media_type?: string;
    icon?: string;
    is_paused?: boolean;
    official_rating?: string;
    runtime_minutes?: number;
    genres?: string[];
    backdrop_url?: string;
    community_rating?: number;
    critic_rating?: number;
    artist_name?: string;
    repeat_mode?: string;
    shuffle_mode?: string;
    is_favorite?: boolean;
    supports_remote_control?: boolean;
    sound_mode?: string;
    sound_mode_list?: string[];
    overview?: string;
    media_segment_type?: string;
    segment_end_seconds?: number;
}

export interface JellyHANowPlayingCardConfig extends LovelaceCardConfig {
    metadata_items?: NowPlayingMetadataField[];
    session_items?: NowPlayingSessionField[];
    entity: string;
    title?: string;
    show_title?: boolean;
    show_media_type_badge?: boolean;
    badge_style?: 'poster' | 'header' | 'inline' | 'none';
    media_type_badge_style?: 'poster' | 'header' | 'inline' | 'none';
    show_ratings?: boolean;
    show_runtime?: boolean;
    show_genres?: boolean;
    show_year?: boolean;
    show_client?: boolean;
    show_device_name?: boolean;
    show_user?: boolean;
    show_subtitle?: boolean;
    show_time?: boolean;
    show_background?: boolean;
    use_series_image?: boolean;
    show_description?: boolean;
    show_controls?: boolean;
    idle_backdrop_cycle?: boolean;
    idle_cycle_interval?: number;
    idle_display_mode?: 'backdrop' | 'card';
    playing_display_mode?: 'card' | 'full_art';
    playing_artwork_source?: 'backdrop' | 'poster';
    playing_artwork_fit?: 'cover' | 'contain';
    idle_media_type?: 'both' | 'movies' | 'series' | 'movies_episodes' | 'episodes';
    idle_content_source?: 'random' | 'movies' | 'series' | 'recent' | 'latest_movie' | 'latest_episode' | 'latest_both';
    idle_recent_limit?: number;
    theme?: 'auto' | 'light' | 'dark';
    power_entity?: string;
    power_state_entity?: string;
    show_power_button?: boolean;
    show_power?: boolean;
    stop_on_power_off?: boolean;
    show_volume?: boolean;
    volume_entity?: string;
    show_volume_step_buttons?: boolean;
    volume_step?: number;
    show_skip_segment?: boolean;
    show_transfer_button?: boolean;
    show_audio_track_selector?: boolean;
    transfer_targets?: string[];
    show_roulette?: boolean;
    roulette_entity?: string;
    default_cast_device?: string;
    default_client_device?: string;
    subtitle_mode?: 'auto' | 'none' | 'forced_only' | 'custom';
    subtitle_language?: string;
    enable_browser_player?: boolean;
    modal_service?: string;
    modal_service_data?: Record<string, any>;
    enable_custom_play_actions?: boolean;
    modal_play_actions?: PlayTarget[];
    show_entity_name?: boolean;
    show_modal_entity_name?: boolean;
}

export interface LiveTvProgram {
    id?: string;
    name: string;
    episode_title?: string | null;
    overview?: string | null;
    start_date?: string | null;
    end_date?: string | null;
    is_live?: boolean;
    is_movie?: boolean;
    is_sports?: boolean;
    is_news?: boolean;
    is_kids?: boolean;
    is_premiere?: boolean;
    genres?: string[];
    image_url?: string | null;
}

export interface LiveTvChannel {
    id: string;
    name: string;
    number?: string | null;
    channel_type?: string;
    is_favorite?: boolean;
    logo_url?: string | null;
    current_program?: LiveTvProgram | null;
    next_program?: LiveTvProgram | null;
    upcoming?: LiveTvProgram[];
}

export interface JellyHALiveTvCardConfig {
    type: string;
    entity?: string;
    title?: string;
    layout?: 'list' | 'grid';
    hours_ahead?: number;
    favorites_only?: boolean;
    show_epg_only?: boolean;
    show_next?: boolean;
    show_progress?: boolean;
    show_channel_number?: boolean;
    show_search?: boolean;
    max_channels?: number;
    refresh_interval?: number;
    playback_target?: 'browser' | 'cast' | 'client';
    cast_device?: string;
    client_device?: string;
}

export type MiniPlayerSubtitleField =
    | 'series_episode'
    | 'episode_title'
    | 'year'
    | 'rating'
    | 'genres'
    | 'runtime'
    | 'user'
    | 'device'
    | 'client'
    | 'media_type';

export interface JellyHAMiniPlayerCardConfig {
    type: string;
    entity?: string;
    entities?: string[];
    floating?: boolean;
    position?: 'bottom' | 'top';
    bottom_offset?: number;
    hide_when_idle?: boolean;
    show_progress?: boolean;
    show_stop_button?: boolean;
    show_skip_segment?: boolean;
    show_device_name?: boolean;
    subtitle_items?: MiniPlayerSubtitleField[];
    tap_to_expand?: boolean;
    expanded_display_mode?: 'card' | 'full_art';
    poster_accent_glow?: boolean;
    background_opacity?: number;
    backdrop_blur?: number;
    /** Expanded Now Playing Pop-Up: Power, Volume & Extra Controls */
    show_volume?: boolean;
    volume_entity?: string;
    show_volume_step_buttons?: boolean;
    volume_step?: number;
    show_power_button?: boolean;
    power_entity?: string;
    stop_on_power_off?: boolean;
    show_transfer_button?: boolean;
    show_audio_track_selector?: boolean;
}

// Card registration info
export interface CustomCardInfo {
    type: string;
    name: string;
    description: string;
    preview: boolean;
}

declare global {
    interface Window {
        customCards: CustomCardInfo[];
    }
}

// Declare custom elements
declare global {
    interface HTMLElementTagNameMap {
        'ha-card': HTMLElement;
        'ha-icon': HTMLElement;
        'ha-entity-picker': HTMLElement;
        'ha-textfield': HTMLInputElement;
        'ha-select': HTMLSelectElement;
        'ha-switch': HTMLInputElement;
        'ha-slider': HTMLInputElement;
        'mwc-list-item': HTMLElement;
    }
}
