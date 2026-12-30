# Changelog

All notable changes to JellyHA will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-30

### Breaking Changes
- **Retired Legacy Now Playing Sensors (`sensor.jellyha_now_playing_<user>`):**
  - Removed the deprecated per-user `sensor.jellyha_now_playing_<user>` entities (deprecated since `v1.3.0`) in favor of native `media_player.jellyha_user_<user>` and `media_player.jellyha_device_<device>` entities.
  - Stale `sensor.jellyha_now_playing_*` entries are automatically cleaned up from Home Assistant's entity registry on startup so upgrades leave no orphaned `unavailable` sensors.
  - Removed legacy sensor options from the Now Playing Card entity picker and default stub config. **Migration:** Update any remaining dashboard cards or automations from `sensor.jellyha_now_playing_<user>` to `media_player.jellyha_user_<user>` (identical `playing` / `paused` / `idle` states).

### Added
- **Floating Mini-Player Bar (`custom:jellyha-mini-player-card`):**
  - Added a dedicated **JellyHA Floating Mini-Player** card with live visual editor preview for mobile and desktop dashboards — stays completely hidden (`0px`) when idle, floats via a body portal at the bottom or top of the viewport (automatically offset below the Home Assistant header when top-docked), and auto-detects any active JellyHA player when no entity is specified.
  - Features a frosted-glass pill with configurable `background_opacity` and `backdrop_blur`, animated EQ bars, poster-matched accent glow and lifted progress bar, **Hold-to-Stop** on the Play/Pause button (with circular red progress ring), automatic **Skip Intro/Outro** pill, selectable & drag-to-reorder `subtitle_items` under the title, tap-to-expand into a full Now Playing pop-up sheet (`card` or `full_art` mode with optional Power & Volume controls), and an optional `floating: false` inline docked mode.
- **Live TV EPG ("On Now & Next") Card (`custom:jellyha-live-tv-card`) & Browser Player EPG Timeline:**
  - Added a dedicated **JellyHA Live TV Card** with visual editor (`List` and `Grid` layouts) powered by Jellyfin's Live TV Guide API (`jellyha/get_live_tv_guide` WebSocket endpoint with 60s caching and signed channel/program artwork).
  - Displays channel logos, channel numbers, **On Now** program titles with live progress bar and remaining minutes, **Up Next** schedule, category badges (`LIVE`, `SPORTS`, `MOVIE`, `NEWS`, `KIDS`), optional search bar, `favorites_only` / `show_epg_only` filters, and 1-tap playback to **Browser Player**, **Chromecast**, or **Native Jellyfin Clients** (gracefully showing clickable channel tiles even for channels without XMLTV guide data).
  - Enhanced the in-dashboard **Browser Player** with a Live TV EPG footer bar (**ON NOW** pill, live progress bar, program overview, and **Up Next** timeline) plus direct live HLS playlist streaming.
- **Native Audio Track Selection** ([#95](https://github.com/zupancicmarko/JellyHA/pull/95), thanks [@anubhavvs](https://github.com/anubhavvs)!):
  - Added Home Assistant `sound_mode` and `sound_mode_list` support to JellyHA user and device media players, backed by the active session's Jellyfin audio tracks (including multi-version `MediaSourceId` matching).
  - Switch audio tracks directly via `media_player.select_sound_mode` (Jellyfin `SetAudioStreamIndex` command) from automations, Home Assistant's More Info dialog, or the Now Playing Card.
  - Added an automatic audio-track dropdown to the **Now Playing Card** header in both classic and full-art layouts (auto-hides for single-track media and music; configurable via `show_audio_track_selector: false`).
- **Selectable & Drag-to-Reorder Metadata / Session Chips:**
  - Added native drag-to-reorder chip pickers in the visual editors for **Library Card** (`metadata_items`: Year, Runtime, Date Added, Rating, Genres), **Now Playing Card** (`metadata_items` + `session_items`: User, Device, Client), and **Floating Mini-Player** (`subtitle_items`: Season/Episode, Series/Subtitle, Year, Rating, Genre, Device, Client, User, Media Type).
  - Preserves 100% backward compatibility with all existing `show_*` boolean YAML options.

### Improved
- **Redesigned Official Home Assistant Blueprints Pack (6 Blueprints):**
  - Upgraded and enabled all 6 official automation blueprints ([docs/blueprints.md](docs/blueprints.md)) with JellyHA-filtered entity pickers, native collapsible **Advanced** sections (`Home Assistant 2024.6+`), multi-entity/multi-device support, and no manual `notify.mobile_app_*` typing:
    - **Pause on Doorbell & Auto-Resume:** Multi-sensor & multi-player support, resumes only players paused by the automation, plus optional custom actions.
    - **Auto-Skip Intro, Recap & Outro:** Added Outro/Credits skip toggle and optional multi-player filtering.
    - **New Movie / Episode Notification:** Watch both `Latest Movie` and `Latest Episode` in one automation, pick Companion App devices natively, include rating/4K/HDR badges, tap-to-open dashboard URLs, and custom actions (Telegram/Discord/TTS).
    - **Poster Ambient Lighting Sync:** Choose primary (`poster_dominant_rgb`) or secondary (`poster_palette_rgb`) poster color, debounced stop, and Turn Off / Warm White (2700K) / Restore Previous State / Do Nothing stop behaviors.
    - **Movie Time Lights:** Snapshots and restores previous light states (`scene.create`), ignores music by default, and debounces pause/stop so episode transitions never flash lights.
    - **Kids Bedtime Stop:** Day-of-week schedule, optional bedtime window enforcement, Companion App device picker, and custom warning actions (e.g., TTS speaker announcements).

### Fixed
- **Library Card Poster Focus Outline on `Escape`:**
  - Replaced the harsh square theme-colored `:focus-visible` outline left behind on Library Card posters after closing the More Info modal with `Escape`, blurring active focus cleanly on modal dismiss.

### Security
- **WebSocket & Image URL Hardening:**
  - Sanitized all WebSocket error responses so internal upstream host/network exceptions are logged server-side and never leaked to non-admin clients.
  - Validated `item_id` and URL-encoded `tag` parameters before signing Live TV EPG image proxy URLs.
  - Added a shared `isSafeImageUrl()` validator that blocks protocol-relative URLs (`//` and `/\`) in the Live TV and Floating Mini-Player cards.

## [1.9.0] - 2026-12-26

### Added
- **Movie Roulette (Library Card & Now Playing Card):**
  - Added a casino-inspired **Movie Roulette** picker with a smooth spinning poster reel, audio ticks, mobile haptic feedback, quick filters (`Unwatched`, `Favorites`, `New`, `< 90m`, `< 120m`, `★ 7+`, `★ 8+`, Genre, and Decade), a brushed-gold **Tonight's Pick** ticket stub, and seamless handoff to the More Information modal.
  - **Library Card:** Enable Movie Roulette under **Appearance & Metadata** and choose between **Smart Inline Button** (shares the title row, fits inline in the Search bar, or floats cleanly with no extra rows) or **Roulette Poster Tile** (a mystery `?` poster slot directly in Grid and Carousel layouts).
  - **Now Playing Card:** Adds a compact dice icon button next to the Power button while idle (enabled by default), along with a new **Movie Roulette & Details** editor panel for Cast, Jellyfin Client, Browser, Script, and Custom Play Actions.
- **Scan Specific Library Action (`jellyha.scan_library`)** ([#93](https://github.com/zupancicmarko/JellyHA/pull/93), thanks [@vednolacni](https://github.com/vednolacni)!):
  - Added the `jellyha.scan_library` action to scan a single Jellyfin library (`library_id`) or all libraries of a specific type (`library_type`, e.g., `movies`, `tvshows`, `music`) for new and updated files without scanning your entire server.
  - Supports `wait: true` to wait until the scan finishes and automatically refresh JellyHA's library data afterward.
- **Spotlight Effect on Library Card:**
  - Added subtle sweeping warm-gold spotlight beams behind Library Card posters (enabled by default; toggleable under **Appearance & Metadata → Show Spotlight Effect**).
- **Poster Ambient Lighting Attributes:**
  - Media player entities now expose `poster_dominant_rgb`, `poster_dominant_hex`, and `poster_palette_rgb` extracted from the currently playing poster for RGB / WLED / Hue ambient lighting automations.
- **Photos & Genre Browsing in Media Browser:**
  - Added **Photos** (`PhotoAlbum` → `Photo`) and **Genres** (`/Genres` and `/MusicGenres`) browsing to the Home Assistant Media Browser.
- **Official Automation Blueprint:**
  - Added the **JellyHA — Pause on Doorbell & Auto-Resume** blueprint ([docs/blueprints.md](docs/blueprints.md)) to automatically pause playback when a doorbell or sensor triggers and optionally resume afterward.

### Improved
- **Redesigned Grouped Card Editors:**
  - Reorganized both the Library Card and Now Playing Card visual editors into native collapsible Home Assistant sections with live summaries for a cleaner configuration experience.
- **Memory & HACS Metadata Improvements:**
  - Bounded the internal signed-URL caches (`10,000` library / `500` session entries) to prevent unbounded memory growth, and added official Home Assistant integration categories to `manifest.json`.

### Fixed
- **Expired Poster / Backdrop Image Signatures (`401 Unauthorized`):**
  - Automatically detects and re-signs stale or expired `authSig` image URLs on fast startup and over WebSocket, and signs URLs with `+2h` headroom above the configured `refresh_interval` so 24-hour+ refresh schedules never serve expired artwork links.

## [1.8.6] - 2026-12-19

### Fixed
- **Chromecast 1st Generation Transcoded Playback** ([#78](https://github.com/zupancicmarko/JellyHA/issues/78)):
  - Automatically detects Chromecast 1st Generation devices (EOL `1.36.x` firmware) and streams transcoded movies as progressive fragmented MP4 (`video/mp4`) — and incompatible audio as progressive MP3 — instead of HLS, resolving black screens on Gen 1 receivers with zero configuration required.
  - Keeps HLS transcoding (with full seeking) unchanged for Chromecast Gen 2/3 (`1.56+`) and modern Google Cast devices, and keeps long progressive streams alive through the session proxy without mid-movie timeouts.

### Improved
- **Poster-Matched Title Hover Colors on Library Card:**
  - Hovering or focusing any poster in the Library Card (Grid, Carousel, List, Featured Hero, and Featured Queue) now tints the title text using the poster's dominant color instead of the default Home Assistant theme accent color, matching the currently-playing highlight style.

## [1.8.5] - 2026-12-09

### Improved
- **Season & Multi-Type Support in `jellyha.search`** ([#89](https://github.com/zupancicmarko/JellyHA/issues/89)):
  - Added `Season` as a supported `media_type` in `jellyha.search`, returning `series_name`, `season`, `season_name`, `total_episodes`, and `unplayed_count`.
  - `media_type` in `jellyha.search` now accepts multiple values (e.g., `["Movie", "Season", "Episode"]`), making it easy to fetch recently added movies, seasons, and episodes in a single call while preserving default behavior when omitted.

## [1.8.4] - 2026-12-09

### Improved
- **Faster Library Sync & Lower Memory Usage** ([#83](https://github.com/zupancicmarko/JellyHA/issues/83)):
  - Bulk library syncs now skip heavy per-track stream metadata (`MediaStreams` / `MediaSources`) by default, significantly speeding up Jellyfin queries and reducing Home Assistant memory and storage usage (especially on very large libraries).
  - Stream details (4K, HDR, Dolby Vision, audio tracks, and subtitles) continue to load automatically on demand when opening the More Info modal, playing media, or using search services.
  - Added an optional **"Include media stream details in library sync"** toggle in the integration's Configure settings (off by default) for users who want stream metadata included in the bulk sync cache.

## [1.8.3] - 2026-12-08

### Fixed
- **Non-Blocking Startup & Instant Posters for Very Large Libraries** ([#83](https://github.com/zupancicmarko/JellyHA/issues/83)):
  - Moved the initial full library sync to a background task so Home Assistant startup and integration reloads finish in seconds instead of hanging on `Initializing` or hitting Home Assistant's 5-minute startup timeout on massive (100k+ item) libraries.
  - Even on a brand-new install, the first 500 posters now appear in the Library Card as soon as the first page loads while the rest of the library continues syncing in the background.
  - On subsequent restarts, user/device media players and Library Cards show cached data immediately while the fresh sync completes in the background.

## [1.8.2] - 2026-12-06

### Fixed
- **Clearer Setup Timeout Logs & More Reliable Startup** ([#83](https://github.com/zupancicmarko/JellyHA/issues/83)):
  - Server timeouts during initial setup are now properly logged in Home Assistant under **Check the logs** instead of silently retrying with no log entries.
  - A slow "Next Up" response from the server will no longer block the integration from finishing setup.
- **Better Compatibility with Remux & Jellyfin-Compatible Servers** ([#85](https://github.com/zupancicmarko/JellyHA/issues/85)):
  - Fixed session tracking breaking when a server reports idle devices with empty playback details.
  - Fixed per-user media players and sensors staying `idle` during playback when user IDs use different formatting (dashes or letter casing).

## [1.8.1] - 2026-12-01

### Fixed
- **Duplicate-Named Devices Sharing Play Status** ([#81](https://github.com/zupancicmarko/JellyHA/issues/81)):
  - Prevented `JellyHADeviceMediaPlayer` from falling back to `DeviceName + Client` matching when a session's `DeviceId` already belongs to another configured device or when multiple configured devices share the same normalized name and client (e.g., two `SHIELD (Wholphin)` devices), while keeping the fallback active for uniquely named Android TV / Fire TV clients.
- **Google Cast Speaker Automation Failures (`play_playlist` & `play_music`)** ([#82](https://github.com/zupancicmarko/JellyHA/issues/82)):
  - Removed unsupported top-level `extra` keys (`artist`, `album_name`, `playlist_id`, `playlist_name`, `total_tracks`) from `media_player.play_media` calls in `jellyha.play_playlist` and `jellyha.play_music` that caused `TypeError: BaseMediaPlayer.play_media() got an unexpected keyword argument 'artist'` in `pychromecast`, keeping `artist` and `albumTitle` inside `extra.metadata`.
- **Restricted / Non-Admin Account Setup & Setup Error Visibility** ([#83](https://github.com/zupancicmarko/JellyHA/issues/83)):
  - Imported the missing `CONF_USERNAME` constant in `coordinator.py` so `JellyHASessionCoordinator._async_setup()` falls back cleanly when `/Users` returns `403`.
  - Handled HTTP `403` (`Access forbidden`) on `/Sessions` gracefully by logging a warning once and returning an empty session list instead of failing initial setup with `ConfigEntryNotReady` retries.
  - Added explicit `WARNING` logs before raising `UpdateFailed` during coordinator setup and refresh so Home Assistant's **Check the logs** (`?search=jellyha`) displays the root cause of setup retries.

## [1.8.0] - 2026-11-29

### Added
- **One-Tap Skip Intro / Skip Outro:**
  - Added `jellyha.skip_segment` service supporting both native Jellyfin client sessions (via `session_seek`, or `NextTrack` / `Stop` when Outro/Credits run to end-of-file) and generic Home Assistant `media_player` entities such as Google Cast (`media_player.media_seek`).
  - Enriched `jellyha/get_item` WebSocket responses with Jellyfin `MediaSegments` so Cast devices also display Skip Intro / Skip Outro pills without requiring a native Jellyfin session.
  - Added a responsive frosted-glass **Skip Intro** / **Skip Outro** pill in the Now Playing card (Standard and Full-Art modes) anchored on the right of the playback row so playback controls stay centered, with automatic two-row wrapping on narrow cards and a `Show Skip Intro Button` (`show_skip_segment`) toggle in the card editor.
- **Follow-Me Playback Handoff:**
  - Added `jellyha.transfer_playback` service for failure-safe live handoff between any Jellyfin session player and Google Cast / Chromecast devices, automatically resuming at the live playback timestamp (minus configurable `rewind_seconds`, skipped for Live TV) before stopping or pausing the source player.
  - Added `start_position_seconds` support to `jellyha.play_on_chromecast` (`current_time` in Cast `extra` payload).
  - Added a Follow-Me Transfer button in the Now Playing card header with a frosted-glass target picker popover, automatic target discovery (filtering out Music Assistant audio wrappers for video playback and disambiguating duplicate friendly names with entity-ID subtitles), inline error feedback, and `Show Transfer Playback` (`show_transfer_button`) / `transfer_targets` editor & YAML options.
- **Poster-Matched Playing Highlight on Library Card:**
  - Extracted the poster dominant-color algorithm into a shared cached helper (`color-utils.ts`) and applied it to currently-playing items across all Library Card layouts (Grid, Carousel, List, Featured Hero, Featured Queue) with a softened translucent glow border matching the Now Playing card.

### Fixed
- **Now Playing Progress Bar & Play/Pause Responsiveness:**
  - Fixed `media_position_updated_at` in `JellyHABasePlaybackMediaPlayer` so it only advances when `(item_id, position_ticks, is_paused)` actually changes, preventing stale WebSocket heartbeats from resetting the clock and jumping seconds backwards.
  - Added immediate optimistic Play/Pause state updates in both `media_player.py` (`async_media_play` / `async_media_pause`) and the Now Playing card so toggling Play/Pause updates icons and freezes/resumes the timer instantaneously.
  - Improved optimistic seek handling on the Now Playing card (extended grace window with smart release once server position catches up, disabled `1s` transition during seek) to prevent progress-bar snap-back on slower HLS clients like Moonfin.
  - Removed the `10px` edge-snap deadzone in `_getDragPercent()` for smooth 1:1 scrubbing all the way to `0%` and `100%`.

## [1.7.11] - 2026-11-29

### Fixed
- **Chromecast Transcoding via Home Assistant Media Browser** ([#78](https://github.com/zupancicmarko/JellyHA/issues/78)):
  - Routed Google Cast targets (`platform == "cast"`) resolved through `JellyHAMediaSource.async_resolve_media()` through the shared codec-aware `MediaStrategy` + tokenized HLS proxy (`async_resolve_cast_playback`).
  - Fixes black-screen / `LOAD_FAILED` failures when casting incompatible video/audio codecs (such as HEVC/H.265, 10-bit video, EAC3/DTS/TrueHD 5.1+, or FLAC on legacy Chromecast Gen 1/2/3) directly from Home Assistant's Media Browser or `media_player.play_media` automations, while preserving Direct Play for compatible streams and leaving non-Cast players unchanged.
  - Added `MediaSources[0].MediaStreams` fallback to `MediaStrategy.analyze_media()` and deduplicated Cast playback resolution between `media_source.py` and `services.py`.

## [1.7.10] - 2026-11-27

### Fixed
- **Device Session Matching for `'Jellyfin for '` Clients** ([#80](https://github.com/zupancicmarko/JellyHA/pull/80) by `@sunfirester`):
  - Normalized `'Jellyfin for '` (as well as `'Jellyfin '` and `'Jellyfin-'`) prefixes when matching Jellyfin device media player entities against active sessions, fixing Android TV (e.g. NVIDIA SHIELD), Android, Kodi, Roku, and WebOS entities staying `idle` during active playback.
  - Hardened device/client label parsing with balanced parenthesis scanning from the right so devices with parentheses in their own name (e.g. `Living Room (Main) (Android TV)`) and clients with nested parentheses (e.g. `iPhone (Jellyfin Mobile (iOS))`) match reliably without stripping `'for '` from non-Jellyfin clients.

## [1.7.9] - 2026-11-25

### Fixed
- **Live TV Chromecast, Browser Playback & Now Playing Artwork** ([#79](https://github.com/zupancicmarko/JellyHA/issues/79)):
  - Fixed HTTP 403 `Token item mismatch` errors caused by hyphenated vs. compact UUID formatting in HLS proxy paths and playlist rewriting.
  - Fixed `ValueError: already has OPTIONS handler` during multi-instance setup by removing the redundant `options()` handler on `JellyHAHlsView` and added `HEAD` support for Cast receivers.
  - Fixed Live TV playback in Home Assistant Media Browser's "Web browser" mode (`live.m3u8` direct playlist) and prevented premature termination of shared `LiveStreamId` sessions on inactivity reap.
  - Added friendly channel-name URL aliasing so Home Assistant Media Browser and Chromecast Default Media Receiver display the channel name instead of `master.m3u8?DeviceId=...`.
  - Fixed missing channel poster and blurred backdrop on the Now Playing card when casting Live TV (or proxied VOD HLS) to Chromecast by resolving active `hls_token` sessions in `jellyha/get_item`.

### Security
- **Zero API Key Exposure on Cast & Browser Playback:**
  - Routed `jellyha.play_on_chromecast` VOD/Audio DirectPlay, HLS transcodes, and WebVTT subtitles through Home Assistant's signed/tokenized proxy views instead of embedding raw Jellyfin API keys in Cast URLs.
  - Stripped `api_key`, `ApiKey`, and `token` query parameters from Jellyfin `TranscodingUrl` in `jellyha/resolve_playback` WebSocket responses.
  - Removed raw `api_key` regex extraction from the Now Playing card frontend.
- **Input Validation, Log Redaction & Proxy Hardening:**
  - Added central path-traversal and origin-boundary checks in `JellyfinApiClient._request` plus strict item/session ID validation across `play_music`, `play_live_tv_channel`, `media_source`, `browse_media`, `media_player`, and `jellyha/get_next_up`.
  - Scrubbed `api_key`, `token`, and raw/encoded key values from `JellyfinWebSocketClient` connection URLs and exception logs.
  - Enforced `MAX_ACTIVE_SESSIONS = 64` with LRU eviction in `HlsSessionManager` and bounded `limit` / `item_types` on WebSocket query commands.
  - Changed `Cache-Control` from `public` to `private` on authenticated image/subtitle proxy views, sanitized `Content-Disposition` filenames, and hid raw exception details in `JellyHAStreamView.head` 500 responses.
  - Gated `_getJellyfinUrl()` with `isSafeExternalUrl()` and replaced `innerHTML` with `textContent` in `jellyha-seek-polyfill.ts`.
  - Added automated local security check (`scripts/security_check.py`, `npm run security-check`) and GitHub Actions security workflow (`.github/workflows/security.yaml`).

## [1.7.8] - 2026-11-23

### Fixed
- **Live TV Casting to Chromecast & Browser Player** ([#79](https://github.com/zupancicmarko/JellyHA/issues/79)):
  - Fixed Live TV channels failing to cast from Home Assistant's Media Browser (`📡 Live TV`), `jellyha.play_on_chromecast`, and the built-in browser player.
  - Added Live TV stream detection (`TvChannel` / `LiveTvChannel`, `IsInfiniteStream`, `RequiresOpening`) that opens the live stream via Jellyfin's `PlaybackInfo` (`AutoOpenLiveStream`) / `LiveStreams/Open` endpoints and serves a proxied HLS stream (`application/x-mpegURL`) with `LiveStreamId` forwarding and API key stripping.
  - Added automatic Live TV tuner cleanup (`POST /LiveStreams/Close` and `LiveStreamId` stop reporting) with a dedicated 90-second inactivity timeout so upstream tuners (Threadfin, HDHomeRun, M3U) are released promptly after stopping playback.
  - Preserved all existing Chromecast and VOD playback logic unchanged for movies, TV episodes, home videos, and music.

## [1.7.7] - 2026-11-07

### Added
- **Now Playing Card Tactile Volume Slider Animation**:
  - Added smooth sliding transition with tactile spring rebound overshoot animation when volume is updated externally (remotes, scripts, automation, or physical controls).
  - Maintained instant zero-latency tracking when dragging or adjusting the volume slider directly by suppressing transitions during active user interaction.

### Fixed
- **Volume Level Synchronization on Now Playing Card** ([#77](https://github.com/zupancicmarko/JellyHA/issues/77)):
  - Fixed an issue where the Now Playing volume bar failed to reflect volume updates made directly on physical media players, remotes, or via Home Assistant scripts.
  - Implemented an optimistic volume synchronization state with an active debounce timer and state comparison in `updated()` to prevent stale optimistic volume values from overriding external updates.
- **Chromecast Playback with Text Subtitles**:
  - Resolved playback timeouts and buffering failures on legacy Chromecast devices (e.g. Chromecast Gen 1) when playing media with embedded or external text subtitles (`subrip`, `vtt`, `ass`, `ssa`).
  - Configured media strategy to deliver text subtitles as native WebVTT sidecars during HLS transcoding instead of forcing intensive server-side subtitle burn-in.

## [1.7.6] - 2026-11-02

### Added
- **Play in Browser Audio Track Selector**:
  - Added an intuitive audio track selector in the browser player modal header (`🎧 <LANG> ▾`) next to the close button, displaying the active audio stream and channel/codec info (e.g. `English • 5.1 (AC3)`, `Slovenian • Stereo (AAC)`).
  - Clicking the selector opens a dark popover menu allowing instant audio switching on multi-audio HLS playlists or smooth reload with `audio_stream_index` while preserving current playback timestamp (`video.currentTime`) and playback state.
  - Added support for `audio_stream_index` in `jellyha/resolve_playback` WebSocket command to enforce specific audio track selection in transcoding sessions.

### Fixed
- **Play in Browser PlaybackInfo & Transcoding Session Handling** ([#75](https://github.com/zupancicmarko/JellyHA/issues/75)):
  - Sanitized custom device profiles sent to `/Items/{itemId}/PlaybackInfo` by stripping invalid non-GUID IDs that caused Jellyfin 500 internal server errors.
  - Fixed `DELETE /Videos/ActiveEncodings` by providing `DeviceId="jellyha-browser"`, ensuring FFmpeg transcoding jobs terminate properly on the Jellyfin server when closing the browser player modal.
  - Enforced baseline browser transcoding parameters (`VideoCodec=h264`, `AudioCodec=aac`, `SegmentContainer=ts`, and bitrate limits) while merging server-provided `TranscodingUrl` query parameters.
  - Sanitized debug logging in image views to strip sensitive authentication credentials from Home Assistant logs.

## [1.7.5] - 2026-10-31

### Fixed
- **Now Playing Card Mobile Client Line Visibility** ([#72](https://github.com/zupancicmarko/JellyHA/issues/72)):
  - Removed narrow container query suppression (`@container now-playing (max-width: 320px)`) that unconditionally hid `.client-line` on mobile dashboards and narrow cards, allowing username, client, and device info to render reliably with text truncation.

## [1.7.4] - 2026-10-29

### Fixed
- **Now Playing Card Intermittent Missing Username, Client, and Device Name** ([#72](https://github.com/zupancicmarko/JellyHA/issues/72)):
  - Fixed hardcoded genre height overestimation in `_doLayoutCheck()`: replaced unconditional second-line wrapping assumption (`hGenres = 27`) with dynamic width-based estimation against `.info-container`, ensuring TV episodes with year and genre pills in `poster` and `header` badge modes fit on a single line without falsely pushing the card into `_overflowState = 1` (which hid the client line).
  - Fixed `Math.min` typo in `availableMiddleHeight` clamping calculation (`Math.max(0, rawMiddle - overflowPastCard)`), preventing cards with controls near the bottom edge from collapsing to `_overflowState = 4`.
  - Fixed auto-height layout feedback loop: preserved `_overflowState = 0` in unconstrained / Masonry / stack layouts when `.info-middle` fits without vertical scroll overflow and controls remain within bounds.
  - Added compact vertical margins for `.subtitle`, `.meta-line`, and `.client-line` under `.compact-height` to guarantee full metadata row headroom in default 3-row grid cards.
- **Signed Image URL Caching & Private Window Auth Expiry** ([#72](https://github.com/zupancicmarko/JellyHA/issues/72)):
  - Updated frontend backdrop caching to detect and apply fresh `authSig` tokens for the current item when Home Assistant restarts or tokens refresh.
  - Updated backend URL signing across `coordinator`, `browse_media`, and `services` to pass `use_content_user=True` when signing proxy URLs for `Primary` and `Backdrop` images and media streams, ensuring cached URLs remain valid under the persistent Home Assistant Content user even after transient WebSocket browser sessions (e.g. private browsing windows) disconnect or expire.

## [1.7.3] - 2026-10-27

### Fixed
- **History Graphs and Long-Term Statistics for Count Sensors** ([#69](https://github.com/zupancicmarko/JellyHA/issues/69)):
  - Added `_attr_state_class = SensorStateClass.MEASUREMENT` to all library count sensors (movies, series, episodes, watched/unwatched, favorites, active sessions, transcoding sessions, and storage free space).
  - Ensures Home Assistant charts these sensors as continuous numeric line graphs in the History panel and `history-graph` cards instead of discrete colored categorical timeline bars, and enables long-term statistics for `statistics-graph` cards.

## [1.7.2] - 2026-10-27

### Added
- **Artwork Fit Selection in Full Artwork Playback Mode (`playing_artwork_fit`)**:
  - Adds a new configuration option allowing users to choose how playback artwork is scaled in Full Artwork mode:
    - **Cover** (`cover`, default): Scales and crops the artwork to fill the entire card bounds edge-to-edge.
    - **Contain** (`contain`): Preserves the full uncropped image aspect ratio centered with elegant pure black letterbox / pillarbox bars.
  - Paired side-by-side selection in the card editor under Full Artwork playback mode for easy customization of artwork source and fitting.

## [1.7.1] - 2026-10-25

### Added
- **Full Artwork Playback Mode in Now Playing Card**:
  - Introduces a cinematic full-bleed artwork presentation during active playback (`playing_display_mode: 'full_art'`), complementing the idle screensaver full fanart mode.
  - Option to source either wide **Fanart Backdrop** (`playing_artwork_source: 'backdrop'`) or portrait **Poster** (`playing_artwork_source: 'poster'`) with intelligent top-center focal framing for posters.
  - Complete playback controls (play/pause with animated hold-to-stop radial progress ring, seek forward/back, and volume capsule), progress bar with elapsed/remaining timestamps, badges, and metadata pills layered over an elegant dark gradient scrim.
  - Seamless fallback between fanart backdrop and poster artwork when an item lacks one of the assets.

### Fixed
- **Sections / Grid Dashboard Row Flexibility**:
  - Removed `max_rows: 5` constraint from `getGridOptions()`, allowing the card to expand freely across any number of rows in Home Assistant Sections dashboards.

## [1.7.0] - 2026-10-17

### Added
- **New Featured Layout in Library Card** (idea from [#65](https://github.com/zupancicmarko/JellyHA/pull/65)):
  - Introduces a dedicated spotlight layout featuring a large hero poster for the main item alongside smaller queue cards—perfect for wall tablet dashboards, media room displays, and wide views.
  - Configurable side queue with adjustable columns (1 to 4) and rows (2, 3, or 4), with the large poster automatically scaling proportionally to balance with the side cards.
  - Built-in touch swipe gestures and pagination dots for smooth browsing, with automatic responsive stacking on mobile screens.
- **List Layout Modernization & Ergonomics**:
  - Added optional fanart card backdrops (`show_card_backdrop`) with soft shading and subtle blur for rich visual depth.
  - Refined card proportions and poster sizing for a cleaner, more consistent look across dashboards.
  - Improved text layout with top badges, 2-line title wrapping, and clean description clamping.
  - Multi-column list support that automatically adapts to a single column on narrow screens and mobile.
  - Smooth interactive hover effects and tactile press feedback when clicking cards.
  - Added `show_date_added` option to list card, rendering the addition date in the metadata row right after runtime (`Year • Runtime • Date Added`).
- **Screensaver Badge Placement in Now Playing Card**:
  - Added full support for "Badge in poster" and "Badge inline" placement on the poster screensaver, matching active playback behavior.
  - Choose between sleek corner badges directly on the poster artwork or displaying all badges and metadata inline next to the title.
- **Truncated Title Tooltips**:
  - Added native `title` attribute tooltips to card titles with ellipsis truncation across List and Featured queue cards, matching genre pills behavior on hover.

### Changed
- **Poster Playback Controls & Playing Indicators**:
  - Centered the playback button on posters, combining play/pause with hold-to-stop (press and hold the button to stop playback), matching the Now Playing card.
  - Removed the status text pill (PLAYING/PAUSED) and volume icon from cards to keep poster artwork clean and unobstructed.
- **Instant Item Deletion**:
  - Deleting an item in the details dialog now removes it from your dashboard cards immediately without waiting for a library refresh.
- **Client Device Selection in Library Card**:
  - Filtered the "Play on Jellyfin Client" entity picker to strictly show configured Jellyfin client devices from the JellyHA integration, removing Library Browser and user entities.
  - Added an informative warning banner in the card editor if no client devices have been configured yet in the integration.
- **Glassmorphic Rating & Runtime Badges on Carousel and Grid Posters**:
  - Replaced plain text overlays with modern glassmorphic rating and runtime badges on Carousel and Grid view posters.
- **Unified Metadata & Description Typography**:
  - Unified font sizing for metadata and descriptions across Featured and List layouts.
  - Standardized text sizing across both poster and fanart screensaver modes.
- **Context-Aware Runtime Option for TV Series**:
  - Automatically hides the "Show Runtime" toggle in the Library card editor when browsing "TV Shows Only" (`series`) with TV Content set to "Shows / Series", preventing confusing single-item runtime options for multi-episode series.

### Fixed
- **Chromecast Ultra Playback H.264 Profile & Scaling (Issue [#63](https://github.com/zupancicmarko/JellyHA/issues/63))**:
  - Capped H.264 level parameter to `42` (`h264-level=42`) for modern Chromecast devices. Google Cast specifications cap Chromecast Ultra H.264 hardware decoding at Level 4.2 (`1080p@60fps`), resolving playback stalls where streams marked with Level 5.1 were rejected by Google Cast's Default Media Receiver.
  - Replaced hardcoded `Width=1920&Height=1080` with `MaxWidth=1920&MaxHeight=1080` in the transcode stream query, preventing unnecessary server-side upscaling of SD/DVD media (480p/576p) while still downscaling 4K content to 1080p.
- **Now Playing Card Seeking & Chromecast Buffering Stability**:
  - Prevents the Now Playing card from prematurely flipping to the screensaver/idle backdrop when seeking or dragging the progress bar on Chromecast devices.
  - Displays a spinning loading icon on the play/pause button during seek repositioning and buffering, providing smooth visual feedback while the media player buffers the new timestamp.

### Security
- **Administrator-Only Item Deletion**:
  - Restricts the `delete_item` service to Home Assistant users with administrator privileges, preventing non-admin household users from deleting items on the Jellyfin server.
  - Hides the Delete button in the item details dialog for non-admin users.
- **Input Validation & Path Traversal Protection**:
  - Validates and sanitizes item IDs, session IDs, config entry IDs, stream indices, and image formats across all proxy endpoints (`views.py`), services (`services.py`), and WebSocket handlers (`websocket.py`).
  - Restricts `session_general_command` to a strict whitelist of standard Jellyfin remote commands (`SetVolume`, `Mute`, `Unmute`, `ToggleMute`, `DisplayMessage`, etc.).
  - Rejects traversal attempts (e.g. `../`) and malformed parameters at the API gateway boundary with HTTP 400 Bad Request.
- **HLS Capability Token Scoping & Hard Lifetime**:
  - Scopes ephemeral HLS tokens strictly to their authorized item ID, returning HTTP 403 Forbidden on cross-item path access.
  - Limits file extensions to valid HLS playlist, subtitle, and segment types (`.m3u8`, `.ts`, `.m4s`, `.mp4`, `.key`, `.vtt`, `.webvtt`).
  - Enforces a 4-hour hard maximum lifetime ceiling on HLS sessions regardless of activity touches.
- **Chromecast Metadata & Artwork Privacy**:
  - Routes cast artwork and episode stills through signed Home Assistant proxy URLs, preventing exposure of the Jellyfin API key in media player entity attributes and recorder history.
- **External & Trailer URL Navigation Hardening**:
  - Validates external and trailer URLs before opening, blocking dangerous URI schemes (`javascript:`, `data:`, `file:`, `vbscript:`).
  - Enforces `'noopener,noreferrer'` on all opened browser tabs for strict tab isolation.
- **Sanitized HTTP Error Responses**:
  - Replaces raw backend exception traces with generic, privacy-preserving HTTP 500 error messages for image, stream, subtitle, and HLS proxy endpoints.

## [1.6.0] - 2026-10-11

### Added
- **TV & Display Power Button with Dual-Entity Pairing (Issue [#60](https://github.com/zupancicmarko/JellyHA/issues/60))**:
  - Top-right circular frosted glass power button with unified `36px` dimensions across Active Playback, Ambient Showcase, and Idle Card states.
  - State-responsive visual styling: crisp white (`#ffffff`, matching the pause icon) when ON or ready; dimmed gray-white (`rgba(255, 255, 255, 0.45)`, matching the `−` volume button) when OFF or in standby. Zero cyan glow.
  - Multi-domain support for `media_player`, `switch`, `script`, `button`, `scene`, and `input_boolean`.
  - Automatic fallback: `power_entity` is completely optional; if not specified, it automatically falls back to controlling the card's primary selected Media Player (`entity`).
  - Deterministic TV power: issues `media_player.turn_off` and `media_player.turn_on` rather than toggling apps when controlling media players.
  - Dual-entity pairing via `power_state_entity` for stateless scripts/IR blasters combined with true state sensors (e.g. smart plugs or ping sensors).
  - Configurable `stop_on_power_off` (default `true`) which automatically halts active Jellyfin playback and saves progress when the TV is powered down.
  - Haptic feedback (`_haptic('light')`) on tap with visual depression `:active` animation and activating pulse.
  - Expanded 48px touch hit area around the frosted glass button for effortless, reliable tapping on wall tablets and touchscreens without altering card layout.
- **Capsule Volume Slider with Tactile Scrubbing on Now Playing Card (Issue [#60](https://github.com/zupancicmarko/JellyHA/issues/60))**:
  - Translucent pillow capsule row positioned above the progress timeline bar with continuous track, dominant fill, percentage readout, mute toggle, and discrete `−`/`+` step buttons.
  - External audio routing via `volume_entity` to control AVRs or soundbars while streaming video via Jellyfin (falls back to primary media player if unspecified).
  - Discrete `_haptic('selection')` tactile notches triggered every 5% interval during continuous slider scrubbing.
  - Responsive layout: automatically collapses continuous slider track in compact/poster views while preserving mute toggle, percentage readout, and step buttons.
- **Play on Jellyfin Client Action & Remote Session Control (Feature Request [#62](https://github.com/zupancicmarko/JellyHA/issues/62))**:
  - Added native `play-client` ("Play on Jellyfin Client") action to `click_action`, `hold_action`, and `double_tap_action` on the Library Card, and `'client'` target support to `modal_play_actions` in the More Information dialog.
  - Enables direct 1-tap playback to supported Jellyfin client applications (Android TV, Google TV, Fire TV, Moonfin for Android, Jellyfin Web, Desktop/JMP, Wholphin, Roku, etc.) via Jellyfin's remote session control API (`POST /Sessions/{sessionId}/Playing?playCommand=PlayNow&itemIds={itemId}`), bypassing Chromecast transcoding overhead entirely.
  - Documented client compatibility: noted that the official Jellyfin Android mobile app and iOS/Swiftfin currently do not implement incoming remote playback initiation commands, and recommended Wholpin, Moonfin or similar for Android mobile playback.
  - Added configurable `default_client_device` in the Library Card YAML configuration and visual editor (filtered to JellyHA client device media players `media_player.jellyha_device_*`).
  - Added interactive client device picker fallback in the More Information modal when multiple active client sessions are online or when no default device is configured.
  - Smart Cast Delegation: Updated `jellyha.play_on_chromecast` to automatically intercept JellyHA client device and session media player entities (`media_player.jellyha_device_*`, `media_player.jellyha_user_*`) and seamlessly route them to `jellyha.session_play`, preventing confusing Google Cast media receiver failures when users select their Jellyfin TV client instead of a Chromecast.
- **Now Playing Card Inline Media Type, Runtime & Rating Badges**:
  - When `badge_style` is set to "Inline with Metadata" (`'inline'`), Media Type badges (`MOVIE`, `S01E01`, `SERIES`), Runtime, and Community Rating badges are relocated directly inline into the metadata line alongside release year and genres (`[Badge] • Year • Runtime • [★ Rating] [Genre]`), matching the screensaver / idle card layout.
- **Simultaneous Multi-Device "Now Playing" Overlays on Library Card Posters**:
  - Dynamically resolves active media players on a per-poster basis across `default_cast_device`, `default_client_device` (e.g. Wholphin, Moonfin, Android TV), and active JellyHA hardware players (`media_player.jellyha_*`).
  - Supports multiple posters simultaneously displaying active playback overlays with live status (`playing`, `paused`, `buffering`, `REWINDING`) when different media items play across separate devices at the same time.
  - Controls (Play/Pause, Stop, Rewind) on each poster independently target the specific media player responsible for that title.
  - Expanded `shouldUpdate` reactive observation on the Library Card to re-render in real-time when playback starts, pauses, or stops across all candidate devices.
- **Browser Player PlaybackInfo-Driven HLS Transcoding Fallback (Fixes [#61](https://github.com/zupancicmarko/JellyHA/issues/61))**:
  - Automatically queries Jellyfin's `PlaybackInfo` endpoint with a standardized HTML5 browser device profile to determine stream compatibility.
  - Transparent HLS transcoding fallback for video containers and audio codecs unsupported natively by desktop browsers (e.g., AVI/Xvid, AC3, DTS, TrueHD) while preserving zero-overhead DirectPlay for browser-compatible formats (H.264/AAC in MP4/WebM).
  - Code-split dynamic loading of `hls.js` on Chromium, Firefox, and Edge browsers, paired with native HLS playback on Apple Safari and iOS devices (`application/vnd.apple.mpegurl`).
  - Secure in-memory capability token proxy (`/api/jellyha/hls/{token}/{path}`) that dynamically sanitizes `.m3u8` master and variant playlists, rewriting segment routes and completely stripping Jellyfin API keys from client network traffic.
  - Active transcode session lifecycle management: automatically terminates active ffmpeg encoding sessions (`DELETE /Videos/ActiveEncodings` and `POST /Sessions/Playing/Stopped`) when the browser modal is closed or on background idle session expiration, preventing orphaned transcoding jobs and server CPU exhaustion.

### Changes
- **Media Player User & Device Naming Differentiation**:
  - Differentiated per-user and per-device media players in the Home Assistant UI by prefixing entity display names with `User` and `Device` (rendering as `JellyHA User <username>` and `JellyHA Device <device_name>`).
  - Home Assistant automatically suggests `media_player.jellyha_user_<username>` and `media_player.jellyha_device_<device_name>` for new entities.
  - Full backwards compatibility: preserved existing entity unique IDs so existing installations, automations, and scripts continue operating seamlessly without breaking changes.
- **Configuration Wizard Multi-Instance, Device Selection & Library Flow**:
  - Structured the integration setup wizard into dedicated, intuitive steps:
    1. **Select Libraries**: Focused solely on choosing which Jellyfin libraries to include (`CONF_LIBRARIES`) and configuring the library refresh interval (`CONF_REFRESH_INTERVAL`).
    2. **Select Client Devices (Optional)**: Directly select discovered Jellyfin client devices to automatically generate dedicated hardware media players (`CONF_DEVICE_PLAYERS`) for control in Home Assistant and the JellyHA Now Playing Card.
    3. **Configure Instance**: Dedicated step for assigning an optional instance label (`CONF_INSTANCE_LABEL`) with comprehensive multi-instance and multi-server guidance (`JellyHA Movies`, `JellyHA Music`, `JellyHA Server01`, `JellyHA Server02`), eliminating user confusion between library selection and instance labels.
- **Automatic Lovelace Resource Version Cache-Busting**:
  - Automatically registers and updates `/jellyha/jellyha-cards.js?v={version}` in Home Assistant Lovelace resource registry on integration startup, eliminating stale frontend caches across releases.

### Security
- **Media Streaming & Subtitle Proxy Authentication Hardening**:
  - Eliminated unauthenticated `authSig` query parameter check and spoofable `Referer` header bypasses in `JellyHAStreamView` and `JellyHASubtitleView`.
  - Enforced strict Home Assistant session authentication (`hass_user`) or cryptographically verified HMAC signatures (`hass_refresh_token_id`), closing potential authentication bypass vulnerabilities.
- **Zero API Key Leakage Across Services, WebSocket & Logging**:
  - Replaced unproxied direct image URLs in `jellyha.get_playlists` and `jellyha.get_collections` with signed Home Assistant proxy paths (`/api/jellyha/image/...`), preventing leakage of cleartext Jellyfin API keys in `ServiceResponse` payloads returned to users, automations, and scripts.
  - Hardened library and music audio items in `coordinator.py`: replaced direct `stream_url` (which previously exposed `&api_key=...&ApiKey=...` query parameters to browser WebSocket clients and service queries) with cryptographically signed proxy paths (`/api/jellyha/stream/...`).
  - Hardened `jellyha.play_music` and `jellyha.play_playlist`: media URLs and cover art thumbnails are routed via signed Home Assistant proxy paths, preventing exposure of API keys in media player entity attributes (`media_content_id`, `entity_picture`).
  - Redacted query-string API keys in WebSocket connection logging (`ws_client.py`).
  - Expanded diagnostics redaction (`diagnostics.py`) to redact all key variants (`ApiKey`, `token`, `Token`, `secret`, `auth_key`).

### Fixed
- **Non-Administrator User Login via Username/Password (Fixes [#64](https://github.com/zupancicmarko/JellyHA/issues/64))**:
  - Resolved an issue where attempting to set up the integration using a Username and Password failed with `invalid_auth` ("Invalid authentication") for non-administrator accounts.
  - Jellyfin restricts `GET /Users` strictly to server administrators, returning HTTP 403 Forbidden. The config flow now extracts the authenticated user ID and name directly from the login response (`auth_data["User"]`) and automatically advances to library selection when listing all users is prohibited.
  - Added dual HTTP authentication headers (`Authorization` and `X-Emby-Authorization`, along with `X-Emby-Token` and `X-MediaBrowser-Token`) to ensure reverse proxies and custom server configurations properly forward credentials.
  - Prevented infinite periodic `GET /Users` retry loops in `JellyHASessionCoordinator` by falling back to the configured user profile when server-wide user enumeration is disallowed.
- **Chromecast Ultra Video & Audio Stalling on Transcoded Media (Fixes [#63](https://github.com/zupancicmarko/JellyHA/issues/63))**:
  - Resolved an issue where casting transcoded media (e.g. MPEG-2 video, multi-channel surround) to a Chromecast Ultra displayed the title and thumbnail on the projection/TV screen but never started audio or video playback.
  - Tuned modern transcoding audio channels: Google Cast hardware decoders natively support AAC strictly in stereo (2 channels) and fail when decoding 6-channel AAC. Set `TranscodingMaxAudioChannels=2` for AAC transcoding to prevent receiver audio decoder stall.
  - Updated Chromecast HLS streaming content type to the canonical RFC MIME type `application/vnd.apple.mpegurl` (replacing obsolete `application/x-mpegURL`).
  - Synchronized streaming and WebSocket client `DeviceId` with the integration's authenticated session `DeviceId` (`jellyha`), and included `UserId` and token query parameters in cast streaming URLs, resolving periodic authentication challenges ("CustomAuthentication was challenged / Invalid token").

## [1.5.7] - 2026-10-06

### Fixed
- **Play Music Service Parameter Binding (Fixes [#43](https://github.com/zupancicmarko/JellyHA/issues/43))**:
  - Passed `hass` as the required first positional argument when constructing `ServiceCall` inside `async_play_music`.
  - Resolved an issue where service call parameters (`query`, `artist`, `album`, etc.) were shifted into the `service` attribute and discarded from `call.data`, causing `jellyha.play_music` to ignore search filters and always play the first track in the library.

## [1.5.6] - 2026-10-05

### Added
- **Now Playing Card Idle Showcase Modes & Latest Media Spotlights**:
  - Added `idle_content_source` configuration option with support for:
    - `'latest_movie'`: Static spotlight of the newest movie added, sourced in real-time from `sensor.jellyha_latest_movie`.
    - `'latest_episode'`: Static spotlight of the newest episode added, sourced in real-time from `sensor.jellyha_latest_episode`.
    - `'latest_both'`: Alternating showcase between the newest movie and newest episode.
    - `'recent'`: Chronological showcase of the newest library additions with configurable limit via `idle_recent_limit` (default: 15, range: 1–50).
    - `'random'`: Default shuffle behavior preserving complete backwards compatibility.
  - Added dedicated media type filtering for Recently Added showcases:
    - *Movies & TV Shows* (`all`)
    - *Movies only* (`movies`)
    - *TV Shows only* (`tvshows`)
    - *Movies & Episodes* (`movies_episodes`)
  - Added dynamic spotlight badge labeling: displays `LATEST MOVIE` and `LATEST EPISODE` pills with glassmorphic styling, seamlessly integrated with `show_media_type_badge` and `badge_style` (`poster`, `header`, `inline`, `none`).
  - Unified display settings across Active Playback and Idle Showcase: idle modes now directly honor `show_title`, `show_year`, `show_runtime`, `show_ratings`, `show_genres`, `show_media_type_badge`, `show_subtitle`, and `show_description`.

### Fixed
- **Lovelace Custom Card Picker Deduplication**:
  - Added duplicate registration guards in `src/cards/jellyha-library-card.ts` and `src/cards/jellyha-now-playing-card.ts` to ensure cards are not pushed to `window.customCards` more than once if evaluated multiple times.
  - Streamlined installation docs across `README.md`, `info.md`, and `docs/troubleshooting.md` to clarify that manual Lovelace resource registration is no longer required.

## [1.5.5] - 2026-10-05

### Fixed
- **Scoped Custom Element Registry Polyfill Sync & Global Script Bootstrap (Fixes [#56](https://github.com/zupancicmarko/JellyHA/issues/56))**:
  - Implemented dynamic custom element registry synchronization in `src/shared/safe-custom-elements.ts` for Home Assistant Core 2026.10+ and modern frontend builds bundling `@webcomponents/scoped-custom-element-registry`.
  - Added an `Object.defineProperty` hook on `window.customElements` to immediately re-sync and define all JellyHA custom elements onto the new scoped registry the moment Home Assistant's `app.js` replaces the native registry, preventing `Custom element doesn't exist: jellyha-library-card` errors caused by asynchronous script loading order.
  - Added just-in-time element definitions on `customElements.get()` and lifecycle fallback listeners (`whenDefined('home-assistant')`, `whenDefined('hc-main')`) to guarantee card availability across all panels and dashboards.
  - Guarded `customElements.whenDefined` calls in `src/components/jellyha-seek-polyfill.ts` for safe evaluation across environments without promise-based registry methods.

## [1.5.4] - 2026-10-03

### Added
- **Now Playing Card Device Name Display (PR [#54](https://github.com/zupancicmarko/JellyHA/pull/54) by @idomoshe)**:
  - Added `show_device_name` boolean configuration option (default `false`) to display the active device name (e.g., "LG Smart TV", "Bedroom Shield") alongside the username and client.
  - Added visual editor switch with complete translations across all 8 supported languages (`en`, `de`, `fr`, `es`, `it`, `nl`, `sl`, `ru`).

### Changed
- **Now Playing Card Metadata Typography & Spacing**:
  - Unified the client/device/user metadata string format with consistent middle dot separators (`[User] · [Device] · [Client]`).
  - Increased font sizes and padding across active and idle metadata pills (`0.80rem`–`0.85rem`) for improved legibility across desktop and mobile dashboards.
  - Added vertical breathing room (`margin-top: 7px`) between the genres/year row and the client/device line.
- **Documentation & AI Context**:
  - Updated `docs/cards.md` and `llms.txt` with `show_device_name` specification and configuration schemas.

## [1.5.3] - 2026-10-02

### Fixed
- **Android TV & Fire TV Device Session Matching & Metadata Enrichment (Fixes [#27](https://github.com/zupancicmarko/JellyHA/issues/27), PR [#52](https://github.com/zupancicmarko/JellyHA/pull/52))**:
  - Added fallback matching by device name (`DeviceName`, `CustomName`, `DeviceCustomName`) in `JellyHADeviceMediaPlayer`, resolving an issue where Android TV, Google TV, and Fire TV clients remained permanently `idle` because client hardware IDs differed from server `/Devices` internal database row IDs.
  - Prioritized active `session["DeviceId"]` over configured device ID when broadcasting remote control commands, ensuring companion sessions on the same physical client properly receive commands.
  - Enriched `NowPlayingItem` with `MediaStreams`, `MediaSources`, and `Path` from `item_details` in `JellyHASessionCoordinator`, ensuring video dimensions (`width`, `height`, `aspect_ratio`), HDR dynamic range, and `file_path` attributes are reliably populated across both media players and sensors.
- **Hassfest Manifest Core Dependency Compliance**:
  - Removed `aiohttp` from integration `requirements` in `manifest.json` as it is already provided by Home Assistant core.

## [1.5.2] - 2026-09-29

### Added
- **Now Playing Card Ambient Idle Library Showcase (Screensaver & Card Layout)**:
  - Added `idle_backdrop_cycle` option to automatically rotate through your Jellyfin library media covers and fanart backdrops when nothing is actively playing, replacing the static idle placeholder.
  - Supports two presentation styles via `idle_display_mode`:
    - `'backdrop'` (Full Fanart Backdrop / Screensaver): Edge-to-edge backdrop hero art with bottom scrim gradient, title, metadata row (release year, runtime, star rating pill, genre pills), and plot overview.
    - `'card'` (Card Layout): Portrait poster art with dynamic blurred fanart backdrop, title, release year, star rating pill, genre pills, and description.
  - Configurable cycle interval (`idle_cycle_interval`, 5s–120s, default 20s) and media type filtering (`idle_media_type`: `'both'`, `'movies'`, or `'tvshows'`).
  - Seamless hardware-accelerated two-layer `<img>` crossfading for both backdrops and posters with 0% opacity blackout, dimming, or layout shift.
  - Automatic preloading of upcoming slide poster and 960px backdrop images to guarantee instantaneous transitions.
  - Resource efficient: rotation timer automatically halts during active playback, when disconnected, or when dashboard tabs are hidden (`visibilitychange` listener).
  - Integrated into visual card editor with dropdown selectors and toggles translated across all 8 supported languages (`en`, `sl`, `de`, `es`, `fr`, `it`, `nl`, `ru`).
- **Now Playing Card Active Metadata Row Modernization**:
  - Upgraded the active playback metadata row: replaced plain comma-separated text strings with modern frosted-glass genre pills (`.genre-pill`), subtle bullet separator (`.meta-dot`), and clean release year typography (`.meta-year`).
  - Improved client device line (`.client-line`) with refined contrast, letter spacing, and vertical rhythm.
  - Unified vertical spacing across both active and idle card layouts (5px between title and metadata row, 10px between metadata row and description).
- **Latest Media Hero Banner Card Examples Modernization**:
  - Modernized the metadata row in `examples/dashboards/latest_media_hero_card.yaml` for both Movie and TV Episode cards with styled season/episode badges (`b.badge-primary`), subtle resolution pills (`kbd.badge-subtle`), amber star rating pills (`mark.badge-rating`), and frosted-glass genre pills (`em.badge-genre`).
  - Added dedicated badge margin spacing (`margin-right: 8px`, `margin-bottom: 4px`) across both HTML inline styles and card-mod CSS rules for clean, reliable spacing across all dashboard views.
  - Updated example dashboard `grid_options` to `rows: auto` and `columns: 36` for modern section layouts.

### Fixed
- **Now Playing Idle Poster Crossfade & Transition Stability**:
  - Resolved backdrop dimming glitch during slide transitions by replacing CSS `background-image` divs with dedicated hardware-accelerated `<img>` layers.
  - Eliminated text jump jitter by removing redundant `translateY` animation during slide changes.
  - Fixed duplicate genre display on TV series in Card layout by ensuring subtitle only renders genuine taglines.

## [1.5.1] - 2026-09-25

### Fixed
- **Frontend Polyfill & Custom Element Registry Intercept Hardening (Fixes [#47](https://github.com/zupancicmarko/JellyHA/issues/47), PR [#49](https://github.com/zupancicmarko/JellyHA/pull/49))**:
  - Bound `origGet = registry.get.bind(registry)` from the same registry reference as `origDefine` in `jellyha-seek-polyfill.ts`, preventing Home Assistant's scoped custom element registry polyfill from overriding `get()` with an un-upgraded internal registry.
  - Resolved `Uncaught TypeError: Illegal constructor` and endless splash screen freeze on older tablets, browsers, and cached reload sessions (`frontend_es5` / LineageOS / Android 7 WebView).
  - Added strict name guarding (`name !== 'ha-bar-media-player'`) to immediately pass through non-bar elements, insulating `<home-assistant>` and all third-party custom cards from polyfill interception.
  - Scoped the duplicate element registration guard in `safe-custom-elements.ts` strictly to `name.startsWith('jellyha-')` elements.
- **Large Library API Request Timeout & Configurable Budget (Fixes [#48](https://github.com/zupancicmarko/JellyHA/issues/48))**:
  - Raised default `API_TIMEOUT` from 10 seconds to 30 seconds across all Jellyfin HTTP calls (`custom_components/jellyha/const.py`, `api.py`), resolving setup failures and infinite retry loops (`Config entry not ready yet; Retrying in ...`) on large media servers (e.g. 100k+ items).
  - Added configurable `api_timeout` option in Integration Options Flow (range: 10s–120s, default: 30s) so users on very slow hardware, NAS systems with spinning disks, or remote VPN links can customize the timeout budget.
  - Enabled per-request custom timeout override in `JellyfinApiClient._request()`.

## [1.5.0] - 2026-09-23

### Added
- **"Play in Browser" Direct In-Dashboard Playback**:
  - Play videos and audio directly within Home Assistant dashboards using a sleek HTML5 dialog player (`<jellyha-browser-player>`) featuring authenticated stream resolution via Home Assistant's `media_source/resolve_media` API (parity with HA Media Browser).
  - Added `play-browser` action option for Single Tap, Hold, and Double Tap card interactions.
  - Added Browser playback option (`enable_browser_player`) to the More Information card play button, Next Up quick-play, episode rows, and "Play On..." target picker pop-up.
  - Added full support for `type: browser` in `modal_play_actions` (with automatic YAML pre-fill and dynamic toggle sync).
  - Added full subtitle support to "Play in Browser": automatically extracts text-based subtitle streams (SRT, ASS, VTT, etc.) into native HTML5 `<track>` elements with a secure WebVTT proxy endpoint (`/api/jellyha/subtitles/...`, 0% server transcode CPU overhead), native Closed Captions (CC) menu, and automatic language pre-selection matching the card's `subtitle_mode` and `subtitle_language` priority list.
- **Dynamic & Configurable Play Actions in More Info Dialog (Closes [#42](https://github.com/zupancicmarko/JellyHA/issues/42))**:
  - Dynamically adapts the More Info dialog play button, Next Up quick-play, and episode list rows based on available playback targets (hidden if 0 targets, direct 1-click execution if 1 target, and a glassmorphic Action Sheet overlay picker if 2+ targets).
  - Added `enable_custom_play_actions` toggle and `modal_play_actions` configuration to Library Card, with pre-fill from card defaults, warning banner when unconfigured, and YAML state preservation.
  - Added dynamic friendly script name resolution from Home Assistant states (`friendly_name`) and clean entity ID formatting.
  - Added `show_entity_name` option per target (and card-level) to show or hide the subtitle entity ID in the playback picker.
- **Home Assistant 2026.8+ Media Source Search & Modernization**:
  - Implemented `async_search_media` on `JellyHAMediaSource` supporting query dataclasses and keyword filters across Jellyfin libraries.
  - Dynamically enabled `can_search=True` on `BrowseMediaSource` for Home Assistant 2026.8+ environments.
  - Enhanced `async_resolve_media` on `JellyHAMediaSource` to automatically resolve complex containers (BoxSets/collections to their first movie, and series/seasons to their first unplayed episode).
- **Native Media Browsing on Individual Players (Follow-up to [#11](https://github.com/zupancicmarko/JellyHA/issues/11))**:
  - Added `MediaPlayerEntityFeature.BROWSE_MEDIA` and `async_browse_media` to `JellyHABasePlaybackMediaPlayer`, enabling direct Jellyfin media library browsing on all user (`media_player.jellyha_<user>`) and device (`media_player.jellyha_<device>`) media players in Home Assistant.
  - Enhanced `async_play_media` across all player entities to parse `jellyha://` URIs and automatically resolve complex media containers upon selection (albums & playlists to first audio track, BoxSets/collections to first video, and TV shows/seasons to Next Up episode).
- **Playlist Playback & Management Actions**:
  - Added `jellyha.play_playlist`: Play Jellyfin playlists on any Home Assistant media player (with live stream URL resolution, cover art, track metadata, and optional `shuffle`) or directly on active Jellyfin client sessions (via server-side queueing).
  - Added `jellyha.get_playlists`: Fetch all user playlists with track counts, durations, and thumbnails to `response_variable`.
- **BoxSet / Movie Collections Support**:
  - Added `jellyha.get_collections`: Fetch all BoxSets and movie collections with item counts and contained movies to `response_variable`.
  - Added 1-tap playback for BoxSets / Collections in the Home Assistant Media Browser: selecting Play on a BoxSet automatically resolves and plays its first movie.
- **Now Playing Card Media Type Badge Placement Styles (Fixes [#20](https://github.com/zupancicmarko/JellyHA/issues/20))**:
  - Added `badge_style` (and alias `media_type_badge_style`) supporting `'poster'` (default), `'header'`, `'inline'` (TV Shows), and `'none'` modes.
  - In `'header'` mode, moves the media type badge (`S01E02` for episodes, `MOVIE` for films, `AUDIO` for music) into the header right-aligned next to the title, keeping poster artwork 100% uncovered.
  - In `'inline'` mode, prepends `S01E02 • ` directly to the episode title for TV shows while keeping movie titles clean with uncovered poster artwork.
  - Added visual card editor dropdown selector and translations across all 8 supported languages (`en`, `sl`, `de`, `es`, `fr`, `it`, `nl`, `ru`).

### Fixed
- **Media Player `volume_level` State Implementation (Fixes [#44](https://github.com/zupancicmarko/JellyHA/issues/44))**:
  - Implemented `volume_level` property on `JellyHABasePlaybackMediaPlayer` (`custom_components/jellyha/media_player.py`) to read `VolumeLevel` (0–100) from the active session's `PlayState` and return normalized, clamped floats (`0.0`–`1.0`).
  - Resolved issue where `volume_level` unconditionally returned `None`, which prevented Home Assistant volume sliders and cards from displaying or syncing player volume.
  - Added safe null-checking for `PlayState` and guarded `is_volume_muted` against sessions with empty playstates.
  - Hardened `async_set_volume_level` to use `round()` before integer casting to prevent precision loss.
- **Stream URL Item ID Resolution (Fixes [#43](https://github.com/zupancicmarko/JellyHA/issues/43))**:
  - Resolved `jellyha.play_music` and `media_player.play_media` extracting the literal string `"stream"` as the `item_id` when supplied with direct stream URLs (e.g. `/Audio/<GUID>/stream?static=true`).
  - Implemented a robust item ID extraction utility (`extract_item_id`) supporting 32-hex GUIDs, UUIDs, stream URLs (`/Audio/.../stream`, `/Videos/.../master.m3u8`), proxy stream URLs, downloads, query parameters (`?itemId=`), and Web UI fragments.
  - Fixed resulting HTTP 400 Bad Request errors (`The value 'stream' is not valid`) and prevented WebSocket client message loop crashes (`IndexError: list index out of range` in `jellyfin-mpv-shim`, Android TV, and Web clients).
- **Home Assistant Voice Assist Search Compatibility (`async_search_media`) (Fixes [#43](https://github.com/zupancicmarko/JellyHA/issues/43))**:
  - Updated `async_search_media` across media player entities to accept modern Home Assistant core's `SearchMediaQuery` dataclass and return `SearchMedia(result=...)`, resolving `TypeError: ...got an unexpected keyword argument 'query'` when Voice Assist (`HassMediaSearchAndPlay`) searches against JellyHA media players.
  - Added `MediaPlayerEntityFeature.SEARCH_MEDIA` and `async_search_media` to all session-backed user and device media players, enabling direct voice searches on individual players.
- **Idle User Media Player Playback (`JellyHAUserMediaPlayer`)**:
  - Fixed an issue where targeting an idle user media player (`media_player.jellyha_<user>`) with `play_media` or `play_music` failed with `"No active Jellyfin session found"` when the user had their Jellyfin client open but was not yet playing media.
  - Updated user session resolution to prioritize active playback while retaining idle sessions, allowing remote playback to start immediately.
- **Direct Session Routing for Music Playback**:
  - Enhanced `jellyha.play_music` to detect when `target_player` is an active Jellyfin session and route playback directly via `api.session_play`, eliminating unnecessary stream URL indirection while continuing to deliver direct HTTP stream URLs to external speakers (Sonos, Google Cast, Chromecast).
- **Series / Season Playback Fallback**:
  - Added automatic fallback to the first unplayed episode (or first episode) when Next-Up episode resolution returns empty for a series or season.
- **"Open in Jellyfin" Action in Library Card & Details Modal**:
  - Fixed "Open in Jellyfin" button in the "More Information" modal (`jellyha-item-details-modal`) and Library Card click/hold action doing nothing due to `item.jellyfin_url` being unpopulated.
  - Added automatic `jellyfin_url` generation in `coordinator._async_transform_item` across all media items, and exposed `server_url` on `sensor.jellyha_library`.
  - Added fallback URL resolution in frontend components from entity state attributes when `jellyfin_url` is missing from older cached data, and updated the modal button to use a native anchor link (`target="_blank" rel="noopener noreferrer"`) to prevent browser/app popup blocking.

## [1.4.0] - 2026-09-15

### Added
- **Dedicated Music Search & Playback Services (Fixes [#26](https://github.com/zupancicmarko/JellyHA/issues/26))**:
  - Added `jellyha.music_search`: An indexed, sub-50ms music search action querying tracks, albums, or artists with FLAC, ALAC, and Hi-Res audio specifications returned to `response_variable`.
  - Added `jellyha.play_music`: A 1-step action to search and play a song or album from Jellyfin directly on any Home Assistant media player (e.g. Kitchen Speaker, Sonos, Google Cast, Wiim, HomePod). Designed for voice assistants (Home Assistant Assist / LLMs) and automations.
  - Added full **FLAC, ALAC & Hi-Res Audio** stream extraction via `MediaStrategy.extract_audio_stream_attributes`: exposes `audio_codec`, `audio_container`, `bit_depth` (16, 24, 32-bit), `sample_rate` (44.1 to 192 kHz), `channels`, `channel_layout`, `bit_rate`, `is_lossless`, `is_hi_res`, and human-readable badges (`audio_quality_label`, e.g. `"24-bit / 96 kHz FLAC (Hi-Res Lossless)"`).
  - Added direct bit-perfect audio stream URLs (`stream_url`) and disk paths (`path`, `filepath`).
  - Added clean display format (`Artist - Song Title`) for music playback in Media Browser, stripping file extensions (`.flac`, `.mp3`) and track number prefixes across `media_player` titles, Media Browser track lists, signed stream URLs, and `Content-Disposition` headers.
  - Full **Multi-Instance Smart Routing**: When running separate instances (e.g. "JellyHA Movies" and "JellyHA Music"), voice commands and automations without explicit instance parameters automatically route to the Music instance.
  - Added `songs`, `albums`, and `artists` count attributes to `sensor.jellyha_library`.
- **Expose Media File Path in Actions & Cards (Fixes [#37](https://github.com/zupancicmarko/JellyHA/issues/37))**:
  - Exposed `path` and `filepath` in the `jellyha.get_item` response, `jellyha.search`, and `jellyha.get_recommendations`, providing the absolute server file path on disk.
  - Injected `path` and `filepath` into the execution variables of the Lovelace Library Card "Run Script" action (`call-service`) and `jellyha_item_clicked` events, making it easy to route local paths to external media players (Kodi, MPV, VLC).
  - Updated the Kodi external player script example ([`card_action_play_on_kodi.yaml`](examples/scripts/card_action_play_on_kodi.yaml)) with direct file path playback mode (`playback_mode: "direct_path"`), enabling direct playback without streaming add-ons when Kodi has access to local or network SMB/NFS storage.
- **Standardized Watched Percentage Sensors (PR [#35](https://github.com/zupancicmarko/JellyHA/pull/35))**:
  - Added `sensor.jellyha_library_movies_watched_percentage`, `sensor.jellyha_library_series_watched_percentage`, and `sensor.jellyha_library_episodes_watched_percentage`.
  - Configured with `SensorStateClass.MEASUREMENT` for Home Assistant Long-Term Statistics (LTS) tracking and historical graphs.
- **Per-Library Storage Size Sensors (PR [#36](https://github.com/zupancicmarko/JellyHA/pull/36))**:
  - Added dedicated per-library storage size sensors (`sensor.jellyha_library_<name>_storage_size`) with `SensorDeviceClass.DATA_SIZE` and `SensorStateClass.MEASUREMENT` in GB with raw byte breakdown.
- **Live TV Support (PR [#38](https://github.com/zupancicmarko/JellyHA/pull/38), Fixes [#11](https://github.com/zupancicmarko/JellyHA/issues/11))**:
  - Added visual Live TV channel browsing with 1-tap playback in the Media Browser under a dedicated **📡 Live TV** category with authenticated channel logos and channel numbers.
  - Added `enable_live_tv` toggle in Integration Options Flow (defaults to `false`) to eliminate unnecessary API polling for setups without TV tuners or IPTV.
  - Added lightweight `sensor.jellyha_live_tv_channels` reporting total channel count with recorder database protection against SQLite attribute size limits.
  - Added dedicated Live TV services: `jellyha.play_live_tv_channel` (direct tuning by channel number or name in a single step, compatible with Home Assistant Voice Assist) and `jellyha.get_live_tv_channels` (searchable channel list with query and limit parameters, plus coordinator RAM fallback).
  - Full multi-instance support and localization across 7 languages (`en`, `sl`, `de`, `fr`, `es`, `it`, `ru`).

### Changed
- **Now Playing Card Migration Documentation (Fixes [#34](https://github.com/zupancicmarko/JellyHA/issues/34))**:
  - Documented the seamless 1-line migration path from deprecated `sensor.jellyha_now_playing_<user>` to `media_player.jellyha_<user>` in `README.md`, `docs/cards.md`, and `docs/entities.md`.
  - Clarified that `custom:jellyha-now-playing-card` retains 100% visual and functional parity (fanart, ratings, season/episode badges, live scrub bar, transport controls) and requires no third-party cards or dashboard rewrites.
  - Enhanced `jellyha.update_favorite` and `jellyha.mark_watched` actions to resolve target `user_id` from entity attributes when called with `media_player.jellyha_<user>`, ensuring correct per-user state in multi-user households.
- **Device Custom Names in Options Flow (PR [#39](https://github.com/zupancicmarko/JellyHA/pull/39))**: Prioritized `CustomName` when generating the device player list in Integration Options Flow, displaying user-assigned nicknames from the Jellyfin Dashboard (e.g., "Living Room OLED") instead of generic hardware labels.

### Fixed
- **Library Card Editor Rendering in Grid and List Layouts**: Fixed card editor fields disappearing or failing to render when selecting Grid or List layouts due to an unhandled `ReferenceError: columnsLabel is not defined`.
- **Music Library Sync & Audio Search Infinite Hang (Fixes [#26](https://github.com/zupancicmarko/JellyHA/issues/26))**:
  - Resolved `media_type: Audio` search hanging indefinitely by enforcing indexed `SortBy=SortName` on audio queries instead of unindexed `DateCreated`, preventing server-side SQLite full table scans across large song libraries.
  - Resolved music-only library instances showing `0` items on `sensor.jellyha_library` and watched sensors by fetching instant item counts from Jellyfin's `GET /Items/Counts?userId={user_id}` without downloading tens of thousands of track objects into Home Assistant memory.
- **Device Session Collisions on webOS & Browsers (Fixes [#39](https://github.com/zupancicmarko/JellyHA/pull/39))**: Enforced exact `DeviceId` matching across device media players, companion session checks, and playback services. This eliminates cross-device session collisions caused by fuzzy 8-character and 16-character prefix slicing, which previously caused LG webOS TVs, Samsung Tizen TVs, and web browser clients to match each other due to shared base64 User-Agent prefixes (`Mozilla/5.0...`).

## [1.3.1] - 2026-09-14

### Added
- **Friendly Stream Filenames & Clean Display Titles**: Generated clean, human-readable display filenames (`Artist - Track Name`, `Series - S01E02 - Episode Name`, `Movie (Year)`) in stream URLs and added `Content-Disposition: inline` headers, ensuring Google Cast devices and external players display proper titles and artist metadata instead of raw Jellyfin GUIDs.
- **Universal Favorites Support**: Added direct API fetching for user favorites across all media types (audio tracks, albums, artists, series, episodes, and movies) with automatic fallback to local cached items.
- **Music & Audio Support in Media Browser**: Added full MIME type classification for audio streams (`audio/flac`, `audio/mp4`, `audio/ogg`, `audio/wav`, `audio/mpeg`) and proper MediaClass hierarchy (`TRACK`, `ALBUM`, `ARTIST`) in the media browser.
- **Album & Playlist Playback Resolution**: Playing a music album or playlist now automatically resolves and plays its first playable track in both the media player and media source integration.
- **Cinematic Latest Media Hero Card Examples**: Added ready-to-use Lovelace dashboard recipes (`latest_media_hero_card.yaml`) for latest movies and episodes featuring backdrop blurring, floating poster art, format pills, and synopsis text.

### Changed
- **Library-Scoped Favorites & Recently Added Browsing**: Scoped favorites and recently added media views to the specific authorized libraries configured for each integration instance via `ParentId` filtering.
- **Active Jellyfin Session Remote Control**: Media player `play_media` requests now automatically route playback to active Jellyfin client sessions for the user, filtering out background clients (Home Assistant and Seerr).
- **Brand Assets Location**: Relocated brand icons and logos into `custom_components/jellyha/brand/` in accordance with Home Assistant integration standards.

### Fixed
- **Album Playback & Invalid Media ID Error (Fixes [#25](https://github.com/zupancicmarko/JellyHA/issues/25))**: Resolved `Cannot play: invalid media_id format: jellyha://album/...` errors when initiating playback on albums and playlists by accepting container media categories and resolving their first playable track. Also fixed silent playback failures for individual music tracks by routing requests to active Jellyfin sessions and streaming proxies.
- **Cast Audio Playback & Streaming Proxies**: Added dedicated proxy endpoints (`/api/jellyha/stream/{entry_id}/{media_type}/{item_id}/{filename}`) with `Accept-Ranges` headers for seamless seeking and streaming on Chromecast devices without exposing API keys.
- **On-Demand API Fallback for Uncached Media**: Resolved missing metadata or playback failures when browsing deeply nested tracks or uncached items by fetching details on-demand via the Jellyfin API.


## [1.3.0] - 2026-09-11

### Added
- **Jellyfin 12.0 Ready**: Full compatibility with Jellyfin 12.0+ WebSocket authentication and modern universal API endpoints (Fixes #23, PR #24 by @odtgit, and #29 with help from @dlip9663).
- **Device-Based Media Players (Resolves [#12](https://github.com/zupancicmarko/JellyHA/issues/12), thanks to @barrelltitor)**: Added dedicated media player entities for physical client devices (e.g., Smart TVs, Apple TV, Fire TV) in Options Flow. These enable room-specific automations (like cinema lighting) regardless of which user is watching.
- **Enhanced Media Players**: `media_player.jellyha_<user>` is now the primary entity for playback and automations, featuring full transport controls (play, pause, stop, seek, shuffle, repeat, volume) and rich state attributes.
- **Community Card Compatibility**: Out-of-the-box compatibility with popular Lovelace cards including **Mini Media Player**, **Mushroom Media Card**, and **Universal Media Player**.
- **Intro & Segment Detection**: Live detection of Intro, Outro, Recap, and Commercial segments (via Intro Skipper or chapters), complete with auto-skip timing attributes and change events.
- **Chapter Awareness**: Media players now expose chapter names, index numbers, counts, and fire chapter transition events.
- **HDR & Dynamic Range Detection (Resolves [#18](https://github.com/zupancicmarko/JellyHA/issues/18))**: Real-time detection of SDR, HDR10, HDR10+, Dolby Vision, and HLG formats to trigger TV picture modes and ambient lighting automations.
- **Run Script Action in Library Card (Resolves [#10](https://github.com/zupancicmarko/JellyHA/issues/10), thanks to @garpernaut)**: Tap, hold, or double-tap any media poster to trigger a Home Assistant script with full media details passed directly into template variables.
- **Shows vs. Episodes in Library Card**: Added an option to display newly added individual episodes instead of full series, with optional series poster art for uniform layouts.
- **Supercharged Search Service (Resolves [#13](https://github.com/zupancicmarko/JellyHA/issues/13), thanks to @deergitseason)**: Added sorting, granular filtering (by studio, person, parent show), and enriched TV episode search results with parent series metadata.
- **Smart Chromecast TV Playback**: Playing a series on Chromecast now automatically resolves to the next unplayed episode.
- **Subtitle Selection for Chromecast (Resolves [#15](https://github.com/zupancicmarko/JellyHA/issues/15), thanks to @danezu-create)**: Added full subtitle controls to `jellyha.play_on_chromecast` and the Library Card editor (`subtitle_mode`: `auto`, `none`, `forced_only`, `custom`, and prioritized language list `subtitle_language`, e.g. `sl, en`). Subtitles are automatically burned into the stream via server-side video transcoding for bitmap formats (PGS, VOBSUB, DVDSUB) and delivered externally for text formats (WebVTT/SubRip), with automatic fallback to user profile preferences or English.
- **Card Editor Polish & Scoped Labels**: Scoped card editor cast fields to **Cast Subtitles** and **Cast Subtitle Priority**, filtered the Default Cast Device picker strictly to Google Cast endpoints, and aligned Double Tap spacing with the cast device selector.
- **New Jellyfin Sensors**: Added dedicated sensors for **Movies Count**, **Series Count**, **Episodes Count**, **Active Transcoding Streams**, and **Media Storage Free Space** (GB & Percentage with breakdown and capacity attributes).
- **Latest Media Sensors**: Added **Latest Movie** and **Latest Episode** sensors featuring rich attributes: runtime, overview, ratings, series and episode info, dynamic range (HDR/DV), resolution, and codecs.
- **Automation & Dashboard Examples**: Added ready-to-use YAML examples in the new `examples/` directory for lighting, auto-skip, notifications, and dashboards.
- **Connected Clients Sensor (Resolves [#30](https://github.com/zupancicmarko/JellyHA/issues/30), thanks to @Grizzelbee)**: Added `sensor.jellyha_connected_clients` — counts all Jellyfin clients that are currently connected, regardless of play state. Unlike Active Sessions, this sensor updates the moment a client opens the app (via WebSocket push) making it ideal for Wake-on-LAN automations. Includes per-client attributes: `user`, `device`, `client`, `last_activity_date`, `is_playing`. See `examples/automations/wol_on_client_connect.yaml`.

### Deprecated
- **Legacy Now Playing Sensors**: `sensor.jellyha_now_playing_<user>` is deprecated in favor of `media_player.jellyha_<user>`, `media_player.jellyha_<device_name>`and will be removed in v2.0.0.

### Changed
- **Cinematic Item Details Modal**: Redesigned the "More Information" dialog with hero backdrop artwork, quick action buttons (Cast, Episodes, Trailer), and technical format badges.
- **Streamlined Documentation**: Replaced inline YAML configurations in `README.md` with organized references to `examples/`.
- **Modernized Card Editors**: All card settings and form inputs now use native Home Assistant selectors.

### Fixed
- **Stack-in-Card & Vertical Stack Layouts (Fixes [#21](https://github.com/zupancicmarko/JellyHA/issues/21), thanks to @bbqbob)**: Resolved layout collapse, clipping, and floating controls when Now Playing cards are placed inside vertical stacks, `stack-in-card`, or clamped Section views.
- **Jellyfin 12.0 Compatibility & Stability (Fixes [#29](https://github.com/zupancicmarko/JellyHA/issues/29), thanks to @dlip9663)**: Fixed API key deletion on reload, updated deprecated user endpoints, and hardened WebSocket keepalives against silent dropouts.
- **Chromecast Playback on Jellyfin 12.0**: Added case-sensitive `ApiKey` parameter to HLS stream manifests (`master.m3u8`), resolving `401 Unauthorized` playback failures when casting to Chromecast devices.
- **Chromecast HLS Stream Manifest Caching & Session Reuse**: Prevented Chromecast from replaying cached segments when switching subtitle streams by injecting unique `PlaySessionId` tokens per transcode job and issuing an automatic device reset before `play_media`.
- **Item Details Dialog Subtitle Pass-through**: Fixed `Play`, `Cast`, and `Play Next Up` actions inside the "More Information" dialog not respecting the card's configured cast subtitle strategy.
- **Large Libraries & Collections (Fixes [#22](https://github.com/zupancicmarko/JellyHA/issues/22), thanks to @Matthieu-Em)**: Fixed movies inside box sets being hidden and added automatic batching so libraries with thousands of items sync completely.
- **Episode & Library Statistics (Fixes [#22](https://github.com/zupancicmarko/JellyHA/issues/22), thanks to @Matthieu-Em)**: Corrected watched episode counts and library sensor aggregation.
- **Service Action Validation (Fixes [#28](https://github.com/zupancicmarko/JellyHA/issues/28), thanks to @slm020)*: Fixed `extra keys not allowed` errors across JellyHA service calls.
- **Episode List Crash**: Fixed a template crash in "View All Episodes" when series contain unrated episodes.
- **Episode Screenshots**: Corrected episode list rows to show individual episode thumbnails instead of series backdrops.
- **Trailer Playback**: YouTube trailer links now open directly in YouTube rather than redirecting to Jellyfin.
- **Theme Border Radius**: Fixed poster corner rounding when using custom themes with large border radii.
- **Date Added & "New" Badges**: Fixed "Show Date Added" and newly-added badges not appearing on library cards.
- **Next Up Filtering**: Fixed favorite and watch status filters not applying to the Next Up view.
- **Episode Favorites**: TV episodes now inherit parent series favorite status so favorite filters and badges work seamlessly.
- **Card Editor Defaults**: Fixed visual editor toggles (playback controls, runtime, genres, background) showing out of sync on newly created cards.
- **Carousel Alignment**: Added a horizontal alignment option (center / left) in the Library Card editor.


## [1.2.0] - 2026-03-22

### Added
- **Multi-Instance Support**: You can now run multiple JellyHA instances concurrently, perfect for multi-server setups (e.g., separate Movies and Music servers).
- **Smart Instance Naming**: Automatically prefixes instance names with `JellyHA` and handles de-duplication to prevent nested names (e.g., `JellyHA Movies`).
- **Immediate Library Refresh**: Added an option to "Refresh fetched data immediately" in the integration config/options flow to force an immediate synchronization after changes.
- **Options Flow User Switching**: You can now switch the connected Jellyfin user profile directly from the integration Options menu without needing to delete and re-add the integration.
- **Dynamic Options Library Selection**: You can now modify the list of synchronized libraries natively via the Options menu, dynamically updating your dashboard content.
- **Configuration Localization**: Deployed fully native UI strings for the new configuration and options flows across German, Spanish, French, Italian, and Russian languages (joining English and Slovenian).
- **Media Browser Support**: Full multi-instance support in the Home Assistant Media Browser. You can now browse and stream from multiple Jellyfin servers concurrently with accurate root-level categorization.
- **Improved Streaming Compatibility**: Enhanced MIME type detection for Audio and Video content, improving playback reliability across various Home Assistant media players (like Chromecast).
- **Home Videos & Music Video Support**: Added support for Home Videos and Music Video library types in background sync.
- **Music & Photos Setup Support**: Expanded config flow to allow Music, Photos, and Home Videos libraries during setup to prevent crashes.
- **Direct Search API**: New `jellyha/search_media` WebSocket endpoint for direct server-side search (perfect for massive music libraries).
- **Expanded Search Service**: The `jellyha.search` service now supports `Audio`, `MusicAlbum`, `MusicArtist`, `MusicVideo`, and `Video` media types.
- **Library Sensor Update**: Added `videos` attribute showing the count of Home Videos.
- **External URL Support**: Added an optional configuration setting for users running Jellyfin in clusters to override the UI base link, ensuring "Open in Jellyfin" actions remain working across public endpoints.
- **Russian Translation**: Extensive frontend and backend translation coverage provided for the Russian language.
- **Refresh Interval Dropdown**: Upgraded the Library Refresh Interval setting from a raw seconds slider to a human-readable dropdown format (e.g. `5 minutes`, `1 hour`).
- **Now Playing Card Updates**:
  - Added elapsed/remaining time display.
  - Added user name information and client details formatting.
  - Added specific Artist and Series name support for Music and TV shows.
  - Added interactive scrubbable progress bar: Drag to seek with real-time visual tracking before committing the jump.
  - Added Favorites and Repeat buttons for music playback directly in the UI.
  - Added visual `-10s` rewind and `+30s` fast-forward controls for video media.
  - Added stop-pulse animation and comprehensive haptic vibration feedback for mobile.

### Changed
- **Now Playing Card**: Improved Now Playing card visuals with dot separators, dynamic colors extracted from posters, glassmorphic progress bar, badges, and refined spacing.
- **Stream View Routing**: Improved internal proxy routing to correctly handle multiple active servers simultaneously without URL collisions.
- **Explicit Frontend Targeting**: Enhanced all card components (Library, Now Playing, Details Modal) to explicitly target their respective integration instances.

### Fixed
- **Empty Setup Dropout**: Fixed an issue where initial setup or reconfiguration would crash if the user did not have standard `movies` or `tvshows` library types (added fallback to `mixed`, `musicvideos` and `homevideos`, protected against completely empty dropdowns).
- **Setup API Headers**: Fixed a double keyword argument error crashing the setup flow logout cleanup routine.
- **Item Details Modal**: Fixed a bug where favorited status was not correctly displayed in the "More Information" card when opened from lists.
- **Progress Bar**: Fixed the immediate snap-back effect when manually jumping or scrubbing the progress bar by optimistically holding the new position for 3 seconds while awaiting the server update.
- **Stop Pulse**: Fixed a bug where the long-press stop shadow-pulse effect rendered as a square instead of a circle.
- **Loading Spinner**: Fixed the loading spinner shrinking during rewind/seek actions, now properly maintaining the 44px play/pause button size.
- **Show All Episodes**: Fixed a bug where the "View All Episodes" button was hidden for series that hadn't been started yet. Restored visibility of the episode list in the "More Information" modal, even when "Next Up" data is not yet available (defaults to Season 1).


## [1.1.0] - 2026-02-15

### Added
- **Per-User Media Player Entities**: Each Jellyfin user now gets their own `media_player` entity (e.g., `media_player.jellyha_username`)
  - Full transport controls: Play, Pause, Stop, Seek, Next Track, Previous Track
  - Volume controls: Set volume level and Mute/Unmute
  - Rich media metadata: Title, series/season/episode info, poster images, duration, position
  - Real-time state updates via WebSocket or polling
  - Automatic session priority (prefers playing over paused sessions)
- **Series Cover Image Option**: Added option to display series posters instead of episode thumbnails
  - Available for **Now Playing card** (all episodes)
  - Available for **Library Card** (Next Up view)
- Enhanced session control API with `session_general_command` for volume and other general commands

### Changed
- Existing user sensors (`sensor.jellyha_now_playing_*`) remain unchanged for backwards compatibility
- Library Browser media_player remains separate and unchanged

## [1.0.5] - 2026-02-15

### Fixed
- Fixed `400 Bad Request` during setup when selecting multiple libraries (ParentId now fetched per library).
- Improved API error reporting by logging response bodies for 4xx responses.
- Optimized API request logic by stopping retries for non-transient 4xx client errors.

### Added
- Enhanced setup diagnostics by logging server name and version at INFO level.

## [1.0.4] - 2026-02-14

### Fixed
- Fixed signed image URL cache expiration bug.

## [1.0.3] - 2026-02-05

### Added
- **Smart Server URL Validation**: Automatically probes `http` and `https` schemes to detect the correct server address, even if the scheme is missing or incorrect.
- **Secure Image Proxy**: All image URLs are now signed with 24-hour expiration for security.
- **Image URL Caching**: Signed URLs are cached by `(item_id, image_type, tag)` to enable proper browser caching.

### Changed
- Changed default minimum rows for Library Card from 5 to 4 for better compactness.
- **Optimized Image Widths**: Reduced bandwidth usage with appropriate sizing
- Image format defaults to WebP with 80% quality in the backend.

## [1.0.2] - 2026-02-01

### Fixed
- Fixed `400 Bad Request` error by removing unused heavy fields from API requests.

## [1.0.1] - 2026-01-31

### Added
- Added `info.md` for HACS repository display.
- Added official branding assets (`logo.png`, `icon.png`).

### Changed
- Improved HACS compatibility and validation.

## [1.0.0] - 2026-01-31

### Added
- **Initial release of JellyHA**
- **JellyHA Library Card**
  - Three layouts: Carousel, Grid, List
  - Pagination with swipe gesture support
  - **Next Up Integration**: Dedicated support for "Next Up" episodes
  - **Auto Swipe & Infinite Scroll**: True infinite scroll (marquee) for unpaginated views
  - **Swipe to Close**: Mobile-friendly swipe-down gesture for "More Info" modal
  - **Double Tap Action**: Configurable double-tap action on items
  - **Pagination Dots**: Option to show/hide dots
  - **Search Bar**: Built-in search bar with Title and Genre filtering
  - Configurable items per page, rows/columns, and alignment
- **JellyHA Now Playing Card**
  - Now Playing banner with media controls
  - Configurable actions for play, pause, stop, seek, rewind
- **JellyHA Sensor**: Sensors for library items
- **Playback Services**: Play, pause, stop, seek, rewind
- **More Info Modal**: Enhanced with swipe to close gesture
- **Cast Support**: Chromecast Gen 1 support
- **Authentication**: Username/Password and API Key support
- **Configuration Flow**: Easy setup via HACS or manual installation
- **Entity Naming**: Managed by Home Assistant
- **Device Naming**: "JellyHA" device naming
- **Automation Examples**: Doorbell pause, Lights control, New Content notification
- **Troubleshooting Guide**: Basic troubleshooting steps
- **Localization**: English, German, Spanish, French, Italian, Slovenian
- **Documentation**: Comprehensive documentation
