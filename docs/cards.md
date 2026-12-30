# Dashboard Cards Configuration

JellyHA provides four custom Lovelace cards for Home Assistant:
- **JellyHA Library Card** (`custom:jellyha-library-card`): Browse and play your media collection with Carousel, Grid, List, and Featured layouts.
- **JellyHA Now Playing Card** (`custom:jellyha-now-playing-card`): View active playback, metadata, audio track selection, and control media sessions with blurred dynamic backdrops.
- **JellyHA Live TV EPG Card** (`custom:jellyha-live-tv-card`): Browse Live TV channels with On Now & Up Next EPG progress and 1-tap playback.
- **JellyHA Floating Mini-Player Bar** (`custom:jellyha-mini-player-card`): Ultra-compact frosted-glass sticky bar that floats while playing and expands into a full Now Playing sheet on tap.

All cards feature full visual configuration editors in the Home Assistant dashboard UI (Add Card -> search for "JellyHA"). YAML configuration is optional.

---

## JellyHA Library Card

The Library Card displays media items from your Jellyfin library with rich artwork, badges, ratings, and custom interaction triggers.

### Basic YAML Configuration

```yaml
type: custom:jellyha-library-card
entity: sensor.jellyha_library
title: Jellyfin Library
layout: carousel
media_type: both
items_per_page: 3
max_pages: 5
```

### Configuration Options

| Option | Type | Default | Description |
|---|---|---|---|
| `entity` | string | **Required** | The sensor entity ID (e.g. `sensor.jellyha_library`) |
| `title` | string | `Jellyfin Library` | Card header title |
| `layout` | string | `carousel` | Layout mode: `carousel`, `grid`, `list`, or `featured` |
| `media_type` | string | `both` | Media filter: `movies`, `series`, `next_up`, or `both` |
| `tv_content` | string | `series` | Content type when TV shows are active: `series` (Shows / Series) or `episodes` (Individual Episodes) |
| `columns` | number | `4` | Number of columns for grid, list, and featured layout (in Featured layout, controls the number of side card columns beside the hero poster, 1 to 4). Changes to number of rows when Grid layout has Auto-Swipe enabled. |
| `rows` | number | `3` | Number of side card rows in Featured layout (`2` or `3`). In 2-row mode, the hero poster scales proportionally (~240px tall) to match the 2 side card rows. |
| `items_per_page` | number | `3` | Items visible per page for Carousel, Grid, and List layouts. In Featured layout, items per page is hidden and strictly calculated from columns and rows (`1 + columns * rows`). For more than 8 rows in Grid view, set this via the YAML code editor. |
| `max_pages` | number | `5` | Maximum number of pages to display (set to `0` for infinite pagination) |
| `auto_swipe_interval` | number | `0` | Auto-scroll interval in seconds (`0` = disabled) |
| `new_badge_days` | number | `3` | Items added within X days display a "New" badge |
| `click_action` | string | `more-info` | Action on single tap: `more-info`, `play-browser`, `play-client`, `cast`, `jellyfin`, `trailer`, `call-service` (Run Script), or `none` |
| `click_service` | string | `''` | Target Home Assistant script entity to execute on tap (e.g. `script.card_action_play_on_wholpin`) |
| `hold_action` | string | `jellyfin` | Action on press and hold: `jellyfin`, `play-browser`, `play-client`, `cast`, `more-info`, `trailer`, `call-service`, or `none` |
| `hold_service` | string | `''` | Target Home Assistant script entity to execute on press and hold |
| `double_tap_action` | string | `none` | Action on double tap: `jellyfin`, `play-browser`, `play-client`, `cast`, `more-info`, `trailer`, `call-service`, or `none` |
| `double_tap_service` | string | `''` | Target Home Assistant script entity to execute on double tap |
| `enable_browser_player` | boolean | `true` | Enable "Play in Browser" option in card actions and More Information dialog |
| `enable_custom_play_actions` | boolean | `false` | Enable custom playback targets in the More Information dialog via `modal_play_actions` |
| `modal_play_actions` | list | `[]` | List of custom play targets (`client`, `browser`, `cast`, `script`) displayed in the More Info dialog |
| `default_client_device` | string | `''` | Default `media_player` entity used when action is set to `play-client` (filtered to JellyHA client devices in visual editor) |
| `default_cast_device` | string | `''` | Default `media_player` entity used when action is set to `cast` (filtered to Google Cast devices in visual editor) |
| `subtitle_mode` | string | `auto` | Subtitle strategy for casting and browser playback: `auto` (Jellyfin user profile with English fallback), `none` (disabled), `forced_only`, or `custom` |
| `subtitle_language` | string | `''` | Prioritized comma-separated subtitle language codes/names when `subtitle_mode` is `custom` (e.g. `sl, en` or `slv, eng`) for casting and browser playback |
| `show_now_playing` | boolean | `true` | Display interactive "Now Playing" overlay with status and controls (Play/Pause, Stop, Rewind) directly on posters for active playback devices (Chromecast, Jellyfin TV client, mobile/session players). Multiple posters can display overlays simultaneously if different media items are playing on separate devices. |
| `show_title` | boolean | `true` | Display media title text |
| `metadata_items` | list | `['year', 'runtime', 'rating', 'genres']` | Drag-to-reorder list of metadata chips (`year`, `runtime`, `date_added`, `rating`, `genres`) controlling both visibility and display order across all layouts. Falls back to legacy `show_*` booleans when omitted. |
| `show_year` | boolean | `true` | Legacy toggle: display release year |
| `show_ratings` | boolean | `true` | Legacy toggle: display community rating score |
| `show_runtime` | boolean | `true` | Legacy toggle: display runtime duration |
| `show_date_added` | boolean | `false` | Legacy toggle: display date added |
| `show_genres` | boolean | `true` | Legacy toggle: display genre tags |
| `show_description_on_hover` | boolean | `true` | Display plot summary overview on hover or tap |
| `show_media_type_badge` | boolean | `true` | Display Movie / Series badge |
| `show_watched_status` | boolean | `true` | Display watched checkmarks on movies and unplayed episode counts on series |
| `show_search` | boolean | `false` | Display search bar for real-time filtering by title and genre |
| `show_roulette` | boolean | `false` | Enable the **Movie Roulette** picker (available when `media_type` is `movies` or `both`) |
| `roulette_style` | string | `'button'` | Roulette placement: `'button'` (Smart Inline Button — shares title row, search bar, or floats cleanly) or `'tile'` (Movie Roulette poster tile in Grid/Carousel) |
| `show_spotlight` | boolean | `true` | Display subtle sweeping warm-gold spotlight beams behind Library Card posters |
| `metadata_position` | string | `below` | Position of metadata text relative to poster: `below` or `above` |
| `sort_option` | string | `date_added_desc` | Sort order (`date_added_desc`, `date_added_asc`, `name_asc`, `name_desc`, `rating_desc`, `year_desc`) |
| `enable_pagination` | boolean | `true` | Enable pagination controls |
| `show_pagination_dots` | boolean | `true` | Display pagination indicator dots |
| `status_filter` | string | `all` | Filter by watch status: `all`, `unwatched`, `watched` |
| `filter_favorites` | boolean | `false` | Display only favorite items |
| `filter_newly_added` | boolean | `false` | Display only items added within `new_badge_days` |
| `use_series_image` | boolean | `false` | For episodes and Next Up, display parent series cover art instead of episode thumbnail |
| `show_card_backdrop` | boolean | `true` | In Featured layout, display movie/series backdrop fanart in the background of cards (alias: `featured_queue_backdrop`) |

> **Performance Note:** When using **Auto Swipe** with a large number of items, keep `items_per_page` and `max_pages` reasonable to ensure smooth animation on low-power tablets and mobile devices.

---

### Playback Support & Options

JellyHA provides flexible playback options configurable for single tap (`click_action`), hold (`hold_action`), double tap (`double_tap_action`), or through the More Information dialog's target picker (`modal_play_actions`).

#### Cast to Chromecast (`cast`)
Stream media directly to Google Cast devices (Chromecast Gen 1, Ultra, Chromecast with Google TV, Nest Hub smart displays, and Android TV Cast receivers).
- **Configuration**: Set `click_action: cast` (or `hold_action` / `double_tap_action`) and define `default_cast_device: media_player.living_room_chromecast`.
- **Subtitle Support**: **Supported**.
  - Subtitle auto-selection and language preferences are controlled via `subtitle_mode` (`auto`, `none`, `forced_only`, `custom`) and `subtitle_language` (e.g. `sl, en` or `slv, eng`).
  - JellyHA automatically fetches matching text subtitle streams from Jellyfin, converts them to WebVTT, and injects them directly into the Cast media manifest.

#### Play on Jellyfin Client (`play-client`)
Initiate native DirectPlay playback directly inside supported Jellyfin client applications via Jellyfin's remote session control protocol (`POST /Sessions/{sessionId}/Playing`).
- **Configuration**: Set `click_action: play-client` and specify `default_client_device: media_player.jellyha_device_living_room_tv`.
- **How it works**: When tapped, JellyHA sends `jellyha.session_play` to the active client session, and the native Jellyfin app starts playing immediately without Chromecast transcoding overhead.
- *Note*: The Jellyfin client app must be running / open on the target device for an active session to exist.
- **Supported Clients (some of them)**:
  - **Android TV / Google TV / Fire TV** (official Jellyfin for Android TV app)
  - **Moonfin for Android** (Android phone/tablet client with full remote playback support)
  - **Jellyfin Web** (desktop & mobile web browsers)
  - **Jellyfin Media Player (JMP)** / Desktop (Windows, macOS, Linux)
  - **Wholphin** (Android TV client)
  - **Roku** (official Jellyfin for Roku app)
- **Client Limitations & Notes**:
  - **Official Jellyfin Mobile for Android**: The official Jellyfin Android mobile app does not currently implement the incoming remote play receiver protocol (meaning `/Sessions/{id}/Playing` commands are ignored by the app). To remotely trigger playback on Android phones or tablets, use other clients like **Moonfin for Android** or the browser web client.
  - **Official Jellyfin iOS / Swiftfin**: Remote playback initiation is currently not supported by these client apps.
- **Subtitle Support**: Subtitle selection is handled natively inside each client app according to the user's Jellyfin account profile preferences and in-player audio/subtitle menus.

#### Play in Browser (`play-browser`)
Stream media directly inside Home Assistant dashboards using a dedicated authenticated HTML5 browser player (`<jellyha-browser-player>`).
- **Configuration**: Set `click_action: play-browser`.
- **Subtitles & Closed Captions**: **Supported**.
  - The browser player automatically extracts text-based subtitle streams (SRT, ASS, VTT) and serves them via an authenticated WebVTT proxy endpoint (`/api/jellyha/subtitles/...`).
  - You can switch tracks anytime via the player's native Closed Captions (**CC**) menu.
  - Initial track auto-selection respects the card's `subtitle_mode` and `subtitle_language` preferences (prioritizing clean dialogue tracks over SDH/hearing impaired).

#### Play via Script (`call-service` / `Run Script`)
Execute any Home Assistant script when interacting with a card item—or configure it as a custom target in the More Information dialog.
- **Configuration**: Set `click_action: call-service` and select a script entity from the UI dropdown (or define `click_service: script.my_script` in YAML).
- **How it works**: The card triggers the selected script and automatically passes the tapped media item's complete metadata as execution variables (item ID, title, file path, stream URLs, etc.).
- **Subtitle Support**: Managed directly by the target script or external player receiving the media metadata.
- **Full Metadata & Example Scripts**: See [Custom Script Execution (`Run Script`)](#custom-script-execution-run-script) below for the complete variable reference and ready-to-use scripts.

---

### Custom Script Execution (`Run Script`)

When `click_action`, `hold_action`, or `double_tap_action` is set to `call-service` ("Run Script")—or when configured as a script target in `modal_play_actions`—you can select any Home Assistant script from the UI dropdown (or define it in YAML via `click_service`).

When the card triggers the script, it automatically passes the tapped media item's complete metadata as execution variables:

| Variable | Type | Description | Example |
|---|---|---|---|
| `{{ item_id }}` | string | Jellyfin item GUID | `"d8f34a8e..."` |
| `{{ title }}` / `{{ name }}` | string | Media title or episode title | `"28 Years Later"` / `"Episode 1"` |
| `{{ media_type }}` | string | Item classification | `"Movie"`, `"Series"`, `"Episode"`, `"Audio"` |
| `{{ series_name }}` | string | Parent series name (episodes only) | `"Severance"` |
| `{{ series_id }}` | string | Parent series GUID (episodes only) | `"a7b2c1..."` |
| `{{ season }}` | number | Season number | `1` |
| `{{ episode }}` | number | Episode number | `3` |
| `{{ year }}` | number | Release year | `2026` |
| `{{ genres }}` | list | Array of genres | `["Action", "Thriller"]` |
| `{{ rating }}` | number | Community rating score | `7.5` |
| `{{ poster_url }}` | string | Authenticated poster image URL | `"http://.../Primary?..."` |
| `{{ series_poster_url }}` | string | Parent series poster URL (episodes only) | `"http://.../Primary?..."` |
| `{{ backdrop_url }}` | string | Backdrop / fanart image URL | `"http://.../Backdrop?..."` |
| `{{ date_created }}` / `{{ date_added }}` | string | ISO addition date | `"2026-09-08T11:20:00Z"` |
| `{{ last_played_date }}` | string / null | Last playback timestamp | `"2026-09-08T14:30:00Z"` |
| `{{ artist }}` / `{{ artist_name }}` | string | Track or album artist (music only) | `"Hans Zimmer"` |
| `{{ album }}` | string | Album title (music only) | `"Interstellar OST"` |
| `{{ album_artist }}` | string | Primary album artist | `"Hans Zimmer"` |
| `{{ overview }}` / `{{ description }}` | string | Plot synopsis | `"An ex-hitman comes out of retirement..."` |
| `{{ official_rating }}` | string | Age rating / certification | `"R"`, `"PG-13"`, `"TV-MA"` |
| `{{ dynamic_range }}` | string | Dynamic range classification | `"SDR"`, `"HDR10"`, `"Dolby Vision"` |
| `{{ video_range_type }}` | string | Raw Jellyfin classification | `"DOVIWithHDR10"`, `"HDR10"`, `"SDR"` |
| `{{ video_codec }}` | string | Video codec | `"hevc"`, `"av1"`, `"h264"` |
| `{{ dv_profile }}` | number / null | Dolby Vision profile number | `7`, `8`, `5` |
| `{{ is_played }}` | boolean | Watched status | `true`, `false` |
| `{{ is_favorite }}` | boolean | Favorite status | `true`, `false` |
| `{{ runtime_minutes }}` | number | Total runtime in minutes | `122` |
| `{{ jellyfin_url }}` | string | Direct web URL to the item in Jellyfin | `"https://jf.domain/..."` |
| `{{ path }}` / `{{ filepath }}` | string / null | Absolute media file path on server disk (Issue #37) | `"/media/movies/Inception (2010)/Inception.mkv"` |
| `{{ config_entry_id }}` | string | JellyHA instance GUID | `"01KM6..."` |
| `{{ action_type }}` | string | Interaction trigger | `"click"`, `"hold"`, `"double_tap"` |

#### Ready-to-Use External Player Scripts:
- **[Play on Android TV (Wholphin via ADB)](../examples/scripts/card_action_play_on_wholpin.yaml)**: Sends direct playback intent to Wholphin without user confirmation prompts.
- **[Play on Apple TV (Infuse)](../examples/scripts/card_action_play_on_apple_tv.yaml)**: Direct playback handoff to Apple TV.
- **[Play on Kodi (JellyCon & Direct Path)](../examples/scripts/card_action_play_on_kodi.yaml)**: Direct playback handoff to Kodi via JellyCon streaming or direct file path.

---

### Custom Play Actions (`modal_play_actions`)

**More Information Dialog & Play Target Picker**:
  By default, the More Information modal provides 1-tap playback, however, when more than one action is defined, an Action Sheet target picker for configured Cast devices, Jellyfin clients, Browser playback, and scripts is displayed.

<div align="center">
  <img src="./JellyHA-Modal-Play-Actions.png" width="48%" alt="Play Actions" />
</div>

- **Custom Play Actions (`modal_play_actions`)**:
  When `enable_custom_play_actions: true` is enabled, you can define exactly which play options appear in the More Info dialog. By default when you first enable it, it sets up config from the Single, Double-tap and Hold actions.

```yaml
type: custom:jellyha-library-card
entity: sensor.jellyha_library
enable_custom_play_actions: true
modal_play_actions:
  - type: cast
    name: Cast to Chromecast
    device: media_player.office_tv
    icon: mdi:cast
  - type: client
    name: Play on Jellyfin Client
    device: media_player.jellyha_device_samsung_sm_s911b
    icon: mdi:television-play
    show_entity_name: false
  - type: browser
    name: Play in Browser
    icon: mdi:monitor
    show_entity_name: true
  - type: script
    name: Play on Apple TV
    service: script.play_on_apple_tv
    icon: mdi:play
    show_entity_name: false
```

Target Options:
- `type`: Target type (`client`, `browser`, `cast`, or `script`).
- `name` (optional): Custom display label in button and Action Sheet picker.
- `icon` (optional): Custom MDI icon (defaults: `mdi:television-play` for client, `mdi:monitor` for browser, `mdi:cast` for cast, `mdi:play` for script).
- `device`: Required for `type: client` and `type: cast`, target `media_player` entity ID.
- `service`: Required for `type: script`, target script entity ID.
- `service_data` (optional): Extra payload dictionary passed to script.
- `show_entity_name` (optional, boolean, default: `true`): Set to `false` to hide the entity subtitle in the Action Sheet picker.

---

## JellyHA Now Playing Card

The Now Playing Card displays an interactive playback controller for an active user or client device.

<div align="center">
  <img src="./JellyHA-Now-Playing-Card_Updated.png" width="48%" alt="Play Actions" />
</div>

### Basic YAML Configuration

#### User Media Player

```yaml
type: custom:jellyha-now-playing-card
entity: media_player.jellyha_user_admin
title: Now Playing
show_background: true
```

#### Device Media Player
_Note: You can specify JellyHA devices using JellyHA Integration Configuration_
```yaml
type: custom:jellyha-now-playing-card
entity: media_player.jellyha_device_living_room_tv
title: Now Playing
show_background: true
```

> **Entity Support:** Accepts per-user media players (e.g. `media_player.jellyha_user_admin` or legacy `media_player.jellyha_admin`), per-device media players (e.g. `media_player.jellyha_device_living_room_tv` or legacy `media_player.jellyha_living_room_tv`), or legacy Now Playing sensors.

### Configuration Options

| Option | Type | Default | Description |
|---|---|---|---|
| `entity` | string | **Required** | The target media player entity (e.g. `media_player.jellyha_user_admin` or `media_player.jellyha_device_living_room_tv`) |
| `title` | string | `Jellyfin` | Header title text |
| `playing_display_mode` | string | `'card'` | Active playback layout style: `'card'` (classic side-by-side poster + details) or `'full_art'` (cinematic hero artwork filling the card) |
| `playing_artwork_source` | string | `'backdrop'` | Sourced image when `playing_display_mode: 'full_art'`: `'backdrop'` (fanart landscape backdrop) or `'poster'` (movie/show portrait poster) |
| `playing_artwork_fit` | string | `'cover'` | Artwork scaling when `playing_display_mode: 'full_art'`: `'cover'` (scales & crops edge-to-edge) or `'contain'` (preserves uncropped aspect ratio with letterbox bars) |
| `show_background` | boolean | `true` | Display blurred backdrop fanart as card background |
| `show_title` | boolean | `true` | Display media title text |
| `show_subtitle` | boolean | `true` | Display subtitle (artist or series and season/episode info) |
| `show_client` | boolean | `true` | Display client device name (e.g. "Wholphin", "Chrome") |
| `show_device_name` | boolean | `false` | Display the device name (e.g. "LG Smart TV"). With `show_client` also on, both show as "LG Smart TV · Jellyfin Web" |
| `show_user` | boolean | `true` | Display viewer user name |
| `show_time` | boolean | `false` | Display elapsed and remaining playback time |
| `show_media_type_badge` | boolean | `true` | Display media type badge (`MOVIE`, `SERIES`, `EPISODE`) |
| `badge_style` | string | `'poster'` | Media type badge presentation: `'poster'` (default, overlay on artwork), `'header'` (pill in header next to title, keeps poster artwork 100% uncovered), `'inline'` (badge displayed inline in metadata row, e.g. `MOVIE` or `S01E01`, along with runtime and rating), `'none'` (hidden) |
| `show_genres` | boolean | `true` | Display genre tags |
| `show_ratings` | boolean | `true` | Display community rating score |
| `show_runtime` | boolean | `true` | Display total runtime |
| `show_year` | boolean | `true` | Display release year |
| `show_description` | boolean | `true` | Display plot summary / overview in idle showcase |
| `use_series_image` | boolean | `false` | Display series poster cover instead of episode screenshot thumbnail |
| `power_entity` | string | `entity` | Optional entity controlling TV / display power (`media_player.*`, `switch.*`, `script.*`, `button.*`, `scene.*`). If omitted, defaults to the primary media player `entity`. |
| `power_state_entity` | string | `undefined` | Optional secondary entity for reading power state (e.g. smart plug, ping binary sensor) when `power_entity` is a stateless IR script |
| `show_power_button` | boolean | `true` | Display top-right circular glass power button (also accepts `show_power`) |
| `stop_on_power_off` | boolean | `true` | Automatically send Stop command to Jellyfin media session when powering off TV |
| `show_volume` | boolean | `false` | Display the translucent capsule volume slider row (automatically enabled if `volume_entity` is set) |
| `volume_entity` | string | `entity` | Entity to route volume adjustments to (e.g. external AVR, soundbar `media_player.soundbar`) |
| `show_volume_step_buttons` | boolean | `true` | Display discrete `−` and `+` step buttons inside the volume capsule |
| `volume_step` | number | `5` | Percentage step delta for discrete `−` and `+` buttons (e.g. `5` for 5%) |
| `idle_backdrop_cycle` | boolean | `false` | Enable ambient screensaver slideshow when the card is idle |
| `idle_content_source` | string | `'random'` | Content to showcase when idle: `'random'` (shuffle library), `'recent'` (newest additions), `'latest_movie'` (spotlight latest movie), `'latest_episode'` (spotlight latest episode), `'latest_both'` (alternate latest movie & episode) |
| `idle_recent_limit` | number | `15` | Maximum number of recent items to cycle when `idle_content_source: recent` (min: 1, max: 50) |
| `idle_cycle_interval` | number | `20` | Interval in seconds between slide transitions (min: 5, max: 120, disabled when spotlighting a single static item) |
| `idle_display_mode` | string | `'backdrop'` | Idle display presentation: `'backdrop'` (full-bleed fanart screensaver) or `'card'` (poster + backdrop spotlight) |
| `idle_media_type` | string | `'all'` | Media types to cycle during idle: `'all'` (Movies & TV Shows), `'movies'` (Movies only), `'tvshows'` (TV Shows only), or `'movies_episodes'` (Movies & Episodes) |
| `show_roulette` | boolean | `true` | Display the top-right dice icon button next to the Power button when idle to open **Movie Roulette** |
| `roulette_entity` | string | `undefined` | Optional JellyHA library sensor for the Roulette movie pool (auto-detected if omitted) |
| `default_cast_device` | string | `undefined` | Default Chromecast `media_player` target for the More Information modal |
| `default_client_device` | string | `undefined` | Default JellyHA client `media_player` target for the More Information modal |
| `subtitle_mode` | string | `'auto'` | Subtitle strategy when casting from the More Info modal (`'auto'`, `'none'`, `'forced_only'`, `'custom'`) |
| `subtitle_language` | string | `''` | Comma-separated subtitle language priority when `subtitle_mode` is `'custom'` |
| `enable_browser_player` | boolean | `true` | Enable "Play in Browser" in the More Information modal |
| `modal_service` | string | `undefined` | Optional Home Assistant script entity shown in the More Info play menu |
| `enable_custom_play_actions` | boolean | `false` | Override More Information play targets via `modal_play_actions` in YAML |
| `modal_play_actions` | list | `[]` | Custom play targets (`cast`, `client`, `browser`, `script`) for the More Information modal |
| `show_modal_entity_name` | boolean | `true` | Display entity ID subtitles in the More Information play target picker |
| `show_audio_track_selector` | boolean | `true` | Show automatic multi-audio track dropdown in header (`media_player.select_sound_mode`) |
| `metadata_items` | list | `['year', 'runtime', 'rating', 'genres']` | Drag-to-reorder metadata chips (`year`, `runtime`, `rating`, `genres`); falls back to legacy `show_*` flags |
| `session_items` | list | `['user', 'client']` | Drag-to-reorder session info chips (`user`, `device`, `client`); falls back to legacy `show_user` / `show_device_name` / `show_client` |

### Ambient Idle Showcase (Poster or Fanart)

When nothing is actively playing, the Now Playing Card can automatically cycle through your Jellyfin library media covers and fanart backdrops, or spotlight your latest movie / episode additions. You can choose to display either the media poster or fanart when `idle_backdrop_cycle` is set to `true`.

The card directly respects all display settings (`show_title`, `show_year`, `show_runtime`, `show_ratings`, `show_genres`, `show_media_type_badge`, `badge_style`, `show_subtitle`, `show_description`) during idle mode. When spotlighting latest items, the badge dynamically displays `LATEST MOVIE` or `LATEST EPISODE`.

```yaml
type: custom:jellyha-now-playing-card
entity: media_player.jellyha_admin
idle_backdrop_cycle: true         # Enable ambient slideshow when idle (default: false)
idle_content_source: recent       # 'random', 'recent', 'latest_movie', 'latest_episode', or 'latest_both'
idle_recent_limit: 10             # Number of recent items to cycle (default: 15)
idle_cycle_interval: 20           # Time in seconds per slide (default: 20s)
idle_display_mode: card           # 'backdrop' (full fanart) or 'card' (poster + backdrop spotlight)
idle_media_type: all              # 'all', 'movies', 'tvshows', or 'movies_episodes'
```

### Full Artwork Playback Mode (Fanart or Poster)

During active playback, you can showcase media with cinematic full-bleed artwork across the entire card by setting `playing_display_mode: full_art`. All playback controls (play/pause with hold-to-stop ring, seeking, and volume), title, badges, metadata pills, and timestamps are layered over a gradient scrim at the bottom.

You can choose whether full-art mode displays the landscape **Fanart Backdrop** (`playing_artwork_source: backdrop`) or the portrait **Poster** (`playing_artwork_source: poster`), and configure whether artwork scales to fill the card bounds (`playing_artwork_fit: cover`) or remains uncropped inside letterbox bars (`playing_artwork_fit: contain`).

```yaml
type: custom:jellyha-now-playing-card
entity: media_player.jellyha_admin
playing_display_mode: full_art    # 'card' (default) or 'full_art'
playing_artwork_source: backdrop  # 'backdrop' (fanart) or 'poster'
playing_artwork_fit: cover        # 'cover' (fill & crop) or 'contain' (letterbox)
show_time: true
show_volume: true
```


### Playback Controls & Hold-to-Stop

The Now Playing Card includes built-in playback gestures:
- **Tap Play / Pause**: Toggles playback state (`play` / `pause`).
- **Hold Play / Pause (800ms)**: Acts as a **Stop** button (`media_player.media_stop`). While **holding the button**, an animated red progress ring fills around it with haptic vibration feedback when the **stop command is triggered**.
- **Progress Bar Seek**: Tap or drag across the timeline bar to seek through media.
- **Rewind Button**: Quickly jumps back 20 seconds.

### Volume & Audio Controls

Control audio levels directly within the card without relying on external mini-players:
- **Translucent Pillow Capsule**: Frosted glass floating pill positioned neatly above the progress timeline bar.
- **External AVR / Soundbar Routing**: Route volume adjustments directly to an external audio receiver or soundbar (`volume_entity: media_player.soundbar`) while streaming media from Jellyfin. If omitted, volume commands route directly to the primary media player `entity`.
- **Continuous Scrubber**: Dragging the slider dynamically updates volume with real-time percentage feedback.
- **Mute Toggle**: Tapping the speaker icon toggles mute state with visual red indication when muted.
- **Discrete Step Buttons**: Quick `−` and `+` buttons adjust volume in configurable percentage intervals (`volume_step: 5` for ±5%).
- **Audio Track Selection**: Multi-audio video sessions display an automatic header selector populated from the entity's `sound_mode_list`. Choosing a track uses the standard `media_player.select_sound_mode` action without changing the card configuration (set `show_audio_track_selector: false` to hide it). The control appears in both classic and full-art playback layouts, and remains hidden when fewer than two tracks are available or during music playback.

```yaml
type: custom:jellyha-now-playing-card
entity: media_player.jellyha_user_admin
show_volume: true                     # Display volume row (default: false, auto-enabled if volume_entity is set)
volume_entity: media_player.yamaha_avr # Optional external AVR, TV, or soundbar to route volume to
show_volume_step_buttons: true        # Display discrete − and + buttons (default: true)
volume_step: 5                        # Percentage step delta for − and + buttons (default: 5%)
```

### TV / Display Power Control

The Now Playing Card integrates direct hardware power management into the card header across Active Playback, Ambient Showcase, and Idle states:
- **Consistent Top-Right Placement**: Always positioned at the top right with uniform `36px` circular glass dimensions.
- **Clear Power Status**: Inverted bright white-ish button with dark power icon when ON; translucent glass with dimmed gray-white icon when OFF or in standby.
- **Supported Domains**: Works with `media_player.*`, `switch.*`, `script.*`, `button.*`, `scene.*`, and `input_boolean.*`.
- **Automatic Fallback**: If `power_entity` is omitted, the card automatically falls back to controlling the primary media player `entity`.
- **Deterministic Control**: When target is a `media_player`, directly issues `media_player.turn_off` and `media_player.turn_on` rather than toggling apps.
- **Auto-Stop on Power Off**: Powering off the TV while content is playing automatically halts the Jellyfin session and saves playback progress (`stop_on_power_off: true`).

#### How `power_entity` and `power_state_entity` Work Together

Many TVs, projectors, or displays are controlled via stateless methods (IR blasters, Broadlink remotes, Wake-on-LAN packets, or separate ON/OFF scripts) where the control entity cannot report whether the display is currently on or in standby.

To solve this, JellyHA provides **Dual-Entity Pairing**:
- **`power_entity`**: The entity that executes the power command (e.g., `switch.living_room_tv`, `media_player.lg_tv`, `script.tv_toggle`).
- **`power_state_entity`**: An optional secondary sensor that reports the true operational state of the display (e.g., `binary_sensor.tv_ping`, smart plug power meter, or UniFi device tracker). JellyHA automatically treats states `on`, `connected`, `playing`, `paused`, `idle`, `home`, and `active` as **ON**, and `off`, `disconnected`, `standby`, or `not_home` as **OFF**.
To learn more about ICMP (ping) follow here: https://www.home-assistant.io/integrations/ping/

---

#### Configuration Patterns for TV Power

##### Pattern 1: Native Smart TV or Smart Plug (Direct)
If your TV provides a native Home Assistant integration (`media_player.lg_tv`, `media_player.android_tv`) or is plugged into a smart switch:

```yaml
type: custom:jellyha-now-playing-card
entity: media_player.jellyha_user_admin
power_entity: media_player.lg_webos_tv
stop_on_power_off: true
```
*(No `power_state_entity` needed — the entity reports its own state directly).*

##### Pattern 2: Separate ON & OFF Scripts via Template Switch (Recommended)
If you turn your TV on and off using two distinct scripts (e.g. via IR, Wake-on-LAN, ADB, or HDMI-CEC) and track state via network activity or ping, create a **Template Switch** in Home Assistant:

```yaml
# In configuration.yaml
switch:
  - platform: template
    switches:
      living_room_tv:
        friendly_name: "Living Room TV"
        unique_id: living_room_tv_power_switch
        value_template: >-
          {{ is_state('binary_sensor.tv_network_state', 'on') }}
        turn_on:
          action: script.tv_turn_on
        turn_off:
          action: script.tv_turn_off
```

Then in the Now Playing Card:
```yaml
type: custom:jellyha-now-playing-card
entity: media_player.jellyha_user_admin
power_entity: switch.living_room_tv
stop_on_power_off: true
```
*Why this is best:* The Template Switch bundles your separate ON script, OFF script, and state tracking into a single standard switch that Home Assistant, voice assistants, and JellyHA handle natively.

##### Pattern 3: Toggle Script + `power_state_entity` Pairing
If you prefer not to create a template switch, you can create a single wrapper toggle script that branches on your state sensor:

```yaml
# In scripts.yaml
tv_power_toggle:
  alias: "TV Power Toggle"
  icon: mdi:power
  sequence:
    - if:
        - condition: state
          entity_id: binary_sensor.tv_network_state
          state: "on"
      then:
        - action: script.tv_turn_off
      else:
        - action: script.tv_turn_on
```

Then in the Now Playing Card:
```yaml
type: custom:jellyha-now-playing-card
entity: media_player.jellyha_user_admin
power_entity: script.tv_power_toggle
power_state_entity: binary_sensor.tv_network_state
stop_on_power_off: true
```

---

#### How to Set Up the Power State Entity (`power_state_entity`)

When your TV doesn't have a native integration, use one of the following methods to track whether it is ON or in standby:

1. **Ping Binary Sensor (Fastest & Most Common)**:
   Add the native **Ping** integration in Home Assistant (**Settings** → **Devices & Services** → **Add Integration** → **Ping**) and enter your TV's static IP address. It creates `binary_sensor.tv_ping`. When the TV enters standby, network responses drop and the sensor switches to `off`.
2. **UniFi Device Tracker (`device_tracker.tv`)**:
   If your TV disconnects from Wi-Fi in deep standby, pass the UniFi `device_tracker.<tv>` entity directly into `power_state_entity`. JellyHA natively treats `home` as ON and `not_home` as OFF.
3. **UniFi Network Activity / Bandwidth Sensor**:
   If the TV stays associated with Wi-Fi but its network throughput drops to near-zero in standby (as shown in UniFi activity graphs), create a template binary sensor:
   ```yaml
   template:
     - binary_sensor:
         - name: "TV Network State"
           unique_id: tv_network_state
           device_class: running
           state: >-
             {{ states('sensor.tv_network_activity') | float(0) > 10 }}
           delay_off:
             seconds: 30
   ```

---

### Media Type Badge Presentation (`badge_style`)

By default, media type badges (`S01E02` for episodes, `MOVIE` for films) appear as colored pill badges on the top-left corner of the poster image (`badge_style: poster`).

If you prefer your poster artwork or episode screenshot thumbnails to remain completely unobstructed, you can customize the badge presentation using `badge_style` (or in the card visual editor under **Badge Style**):

| `badge_style` | TV Episodes | Movies | Poster Artwork |
|---|---|---|---|
| **`poster`** *(default)* | `S01E02` pill on top-left of artwork | `MOVIE` pill on top-left of artwork | Overlaid badge (runtime and rating on bottom) |
| **`header`** | `S01E02` pill in header right-aligned next to episode title | `MOVIE` pill in header right-aligned next to title | Top of poster artwork **100% Uncovered** |
| **`inline`** | `S01E02` pill displayed inline at start of metadata row (e.g. `[S01E02] • 2026 • 53m • ★ 7.4 • Crime`) | `MOVIE` pill displayed inline at start of metadata row (e.g. `[MOVIE] • 2026 • 2h 15m • ★ 8.1 • Action`) | **100% Uncovered** (runtime and rating badges also move inline, mirroring ambient showcase layout) |
| **`none`** | Hidden (no media type badge) | Hidden (no media type badge) | Top of poster artwork **100% Uncovered** |

#### Example: Uncovered Artwork with Header Badge
```yaml
type: custom:jellyha-now-playing-card
entity: media_player.jellyha_admin
title: Now Watching
badge_style: header
show_background: true
```

#### Example: Inline Metadata Row Badge
```yaml
type: custom:jellyha-now-playing-card
entity: media_player.jellyha_admin
badge_style: inline
show_background: true
```
*In `badge_style: inline`, the media type badge (`MOVIE`, `S01E06`, etc.) moves directly into the metadata row alongside the release year, total runtime, rating score, and genre pills. The poster artwork remains completely uncovered, providing a clean presentation that mirrors the ambient screensaver showcase layout.*

---

### Migrating from Legacy Now Playing Sensors (`sensor.jellyha_now_playing_*`)

Starting in **v1.3.0**, `sensor.jellyha_now_playing_<user>` was deprecated in favor of native media player entities (such as `media_player.jellyha_user_<user>` or per-device `media_player.jellyha_device_<device>`) and has been **removed in v2.0.0**.

**You do NOT need to replace `custom:jellyha-now-playing-card` or switch to third-party cards.** The card natively supports all JellyHA `media_player` entities (`media_player.jellyha_user_*`, `media_player.jellyha_device_*`, and legacy `media_player.jellyha_*`) with 100% visual and functional parity.

#### Card Migration Example
Simply update the `entity` field in your card YAML:

```diff
type: custom:jellyha-now-playing-card
-entity: sensor.jellyha_now_playing_marko
+entity: media_player.jellyha_user_marko
title: Now Playing
show_background: true
```

#### Dashboard Visibility Conditions
If you have conditional cards or badges that show/hide based on playback state:
```yaml
type: conditional
conditions:
  - entity: media_player.jellyha_marko
    state: playing
card:
  type: custom:jellyha-now-playing-card
  entity: media_player.jellyha_marko
```
Because `media_player.jellyha_<user>` outputs the exact same state strings (`playing`, `paused`, `idle`), your existing conditional visibility rules require **no logic changes**.

---

## Live TV EPG Card (`custom:jellyha-live-tv-card`)

Displays Live TV channels from Jellyfin with **On Now** program titles, live progress bars, **Up Next** schedules, category pills (`LIVE`, `SPORTS`, `MOVIE`, `NEWS`, `KIDS`), optional search bar, and 1-tap playback to **Browser Player** (with an in-player Live EPG footer & Up Next timeline), **Chromecast**, or **Native Jellyfin Clients**.

```yaml
type: custom:jellyha-live-tv-card
entity: sensor.jellyha_live_tv_channels
title: Live TV
layout: list # 'list' or 'grid'
show_epg_only: false
show_next: true
show_progress: true
show_channel_number: true
show_search: true
favorites_only: false
playback_target: browser # 'browser', 'cast', or 'client'
# cast_device: media_player.living_room_tv
# client_device: media_player.jellyha_device_living_room_tv
```

For curated dashboard designs, see the **[Lovelace Dashboard Examples](../examples/dashboards/)** (including [live_tv_epg_cards.yaml](../examples/dashboards/live_tv_epg_cards.yaml)).

---

## Floating Mini-Player Bar (`custom:jellyha-mini-player-card`)

Ultra-compact frosted-glass 1-row sticky bar for mobile and desktop dashboards that stays completely hidden (`0px`) when idle, floats cleanly at the bottom or top of the screen while playing (rendered via a body portal so section overflow never clips it, and automatically offset below the HA header bar when `position: top`), tints with the active poster's dominant color, supports **Hold-to-Stop** on the Play/Pause button, shows a lifted poster-matched progress bar + Skip Intro/Outro pill, and expands on tap into a full Now Playing pop-up sheet (with optional Power & Volume controls).

```yaml
type: custom:jellyha-mini-player-card
# Leave entity empty to auto-detect any active JellyHA player, or specify entity / entities:
# entity: media_player.jellyha_user_admin
floating: true
position: bottom # 'bottom' or 'top'
bottom_offset: 16
background_opacity: 68
backdrop_blur: 22
subtitle_items: # Drag-to-reorder chips: season_episode, subtitle, year, rating, genre, device, client, user, media_type
  - year
  - device
show_progress: true
show_skip_segment: true
tap_to_expand: true
expanded_display_mode: card # 'card' or 'full_art'
show_volume: false
show_power_button: false
```

See [examples/dashboards/mini_player_cards.yaml](../examples/dashboards/mini_player_cards.yaml) for multi-room and inline docked configurations.
