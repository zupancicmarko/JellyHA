# JellyHA

[![Marketplace][marketplace-badge]][marketplace-url]
[![GitHub Release][release-badge]][release-url]
[![Buy Me A Coffee][coffee-badge]][coffee-url]

Jellyfin for Home Assistant

<div align="center">
  <img src="./docs/JellyHA-Library-Featured.png" width="48%" alt="Featured View" />
  <img src="./docs/JellyHA-Now-Playing-Card-Updated.png" width="39%" alt="Now Playing Card" />
</div>

<details>
  <summary><b>📸 Click to view all layout variations & screenshots (Carousel, List, Next Up, Details Modal, Card Selector)</b></summary>
  <br>
  <div align="center">
    <img src="./docs/JellyHA-Library-Grid.png" width="44%" alt="Library Card - Grid View" />
    <img src="./docs/JellyHA-Library-More-Information.png" width="48%" alt="More Information" />
    <img src="./docs/JellyHA-Cards.png" width="48%" alt="Add to dashboard" />
    <img src="./docs/JellyHA-Library-List.png" width="48%" alt="List View" />
    <img src="./docs/JellyHA-Library-Carousel.png" width="48%" alt="Carousel View" />
    <img src="./docs/JellyHA-Now-Playing-Card.png" width="48%" alt="Now Playing Card" />
  </div>
</details>

## Features

- 🎬 Display movies and TV shows from your library
- ▶️ In-Dashboard Browser Playback: Stream media directly within your Home Assistant dashboards with native Closed Captions (CC) and subtitle track support
- 📱 Native Jellyfin Client Remote Control: 1-tap playback to official Jellyfin apps (Android TV, Google TV, Fire TV, Web, etc.) via native session control without Chromecast transcoding overhead
- 🎯 Configurable Play Actions: Instant Browser playback, Native Jellyfin Client playback, Chromecast casting, or custom scripts in More Info
- 📺 Cast media directly to Chromecast (Gen 1 supported) with automatic codec detection & HLS transcoding from both Dashboard Cards and Media Browser
- 📡 Live TV Support: Visual channel browsing in Media Browser + **Live TV EPG ("On Now & Next") Card** with live progress and 1-tap playback
- 🎵 Music Support
- 📂 Full integration with Home Assistant Media Browser
- ⏯️ Full playback control: Play, Pause, Stop, Seek, Next/Previous Track, Shuffle, Repeat, Audio Track Selection on Supported Native Clients
- 🎮 Per-user media players with transport and volume controls
- 📺 Dedicated per-device media players with custom Jellyfin nicknames
- 🌈 Real-time Dynamic Range detection: Reporting of `SDR`, `HDR10`, `HDR10+`, `Dolby Vision`, and `HLG`
- 🎨 Four Library Card layouts (Carousel, Grid, List, Featured) + **Floating Mini-Player Bar** and **Live TV EPG Card**
- 🏷️ Customizable & Drag-to-Reorder Metadata Chips across Library, Now Playing, and Floating Mini-Player cards
- 🎲 Movie Roulette: Casino-style random movie picker with filters, sound, and haptic feedback
- 🔍 Built-in Search Bar with Title and Genre filtering
- 🤖 6 Official Automation Blueprints + advanced automation triggers via custom sensors & services
- 🌍 8 languages: English, German, French, Spanish, Italian, Dutch, Slovenian, Russian
- 🚀 Multi-Instance Support: Run multiple servers concurrently

## Documentation

For detailed references, configuration options, entity catalogs, and services, explore the dedicated documentation:

| Guide | Description |
|---|---|
| **[Dashboard Cards Configuration](docs/cards.md)** | Full YAML options, layout guides, and custom script variables for Library, Now Playing, Live TV EPG, and Floating Mini-Player cards |
| **[Official Automation Blueprints](docs/blueprints.md)** | 6 ready-to-import Home Assistant blueprints (Doorbell Pause, Auto-Skip Intro/Outro, New Media Alerts, Poster Ambient Lighting, Movie Lights, Kids Bedtime) |
| **[Entities & Sensors Reference](docs/entities.md)** | Complete catalog of media players, library statistics, disk storage meters, and real-time updates architecture |
| **[Services Reference](docs/services.md)** | Playback, casting, search, library manipulation actions, and multi-instance targeting |
| **[Examples & Cookbook](examples/README.md)** | Ready-to-use automations, external player scripts (Android TV ADB, Apple TV, Kodi), and Lovelace layouts |
| **[AI Assistant Context (`llms.txt`)](llms.txt)** | Compact, authoritative reference file designed for prompt context in ChatGPT, Claude, and Cursor |
| **[Troubleshooting & FAQ](docs/troubleshooting.md)** | Solutions for custom element errors, browser caching, and diagnostic logging |

## Installation

### Via Home Assistant Marketplace (Recommended)

[Home Assistant Marketplace](https://www.home-assistant.io/integrations/marketplace/) (formerly HACS) is built directly into Home Assistant 2026.11+.

**Option A: Using the Quick Link**

[![Open your Home Assistant instance and open a repository in the Marketplace.](https://my.home-assistant.io/badges/marketplace_repository.svg)](https://my.home-assistant.io/redirect/marketplace_repository/?owner=zupancicmarko&repository=jellyha&category=integration)

**Option B: Manual Search**

1. Open **Settings** -> **Marketplace** in Home Assistant *(or **HACS** on Home Assistant < 2026.11)*.
2. In the search bar, type **JellyHA**.
3. Select the **JellyHA** integration and click **Download**.
4. **Restart Home Assistant**.

### Manual Installation

1. Copy `custom_components/jellyha` to your `config/custom_components/` directory.
2. **Restart Home Assistant**.

> [!NOTE]
> **Automatic Dashboard Cards Registration:** All four dashboard cards (`jellyha-library-card`, `jellyha-now-playing-card`, `jellyha-live-tv-card`, and `jellyha-mini-player-card`) are automatically registered into Home Assistant when the integration loads. You do **not** need to manually add `/jellyha/jellyha-cards.js` to Lovelace Resources anymore.

## Setup

### Connect via Quick Link

[![My Home Assistant][my-ha-badge]][my-ha-url]

### Manual Setup

1. Go to **Settings** -> **Devices & Services** -> **Add Integration**.
2. Search for **JellyHA**.
3. Enter your Jellyfin server URL and select authentication method (**Username/Password** or **API Key**).
   - Optional: Enter an **External URL** if accessing via a reverse proxy or WAN address.
4. Enter your credentials or API key:
   - **Username / Password**: Fully supports both administrator and standard (non-admin) accounts. Non-admin users automatically bind directly to their own account and personal libraries.
   - **API Key**: Recommended for server administrators; allows monitoring any managed user across the server without coupling to a personal password.
5. Select the libraries to monitor (and user account if authenticating with admin privileges).
6. **Instance Label (Optional)**: Add a custom label (e.g., `4K Server`, `Kids`) when connecting multiple Jellyfin instances.
7. Click **Submit**.

### Integration Options

To adjust settings after initial configuration:

1. Go to **Settings** -> **Devices & Services** -> **JellyHA** -> **Configure**.
2. Adjust the **Library Refresh Interval** (from pure WebSocket push to periodic polling).
3. Select **Client/Device Media Players** to create dedicated media players for physical hardware (e.g. Smart TVs, Android TV boxes).
4. Set an **External URL** or trigger an immediate cache refresh.

### Getting a Jellyfin API Key

1. Open the Jellyfin Web Dashboard.
2. Go to **Administration** -> **Dashboard** -> **Advanced** -> **API Keys**.
3. Click **+** to generate a new key, and paste it into Home Assistant.

### Supported Library Types

| Library Type | Library Card Support | Background Sync | Search Service | Now Playing & Playback |
|---|---|---|---|---|
| Movies | ✅ | ✅ | ✅ (`jellyha.search`) | ✅ |
| TV Shows | ✅ | ✅ | ✅ (`jellyha.search`) | ✅ |
| Music | ❌ *(Media Browser & Services)* | ✅ *(Count & Cache)* | ✅ (`jellyha.music_search`) | ✅ (`jellyha.play_music`) |
| Live TV | ❌ *(Media Browser & Services)* | ✅ *(Channels)* | ✅ (`jellyha.get_live_tv_channels`) | ✅ (`jellyha.play_live_tv_channel`) |
| Playlists | ❌ *(Media Browser & Services)* | ✅ *(On-Demand)* | ✅ (`jellyha.get_playlists`) | ✅ (`jellyha.play_playlist`) |
| BoxSets / Collections | ❌ *(Media Browser & Services)* | ✅ *(On-Demand)* | ✅ (`jellyha.get_collections`) | ✅ *(1-Tap Playback)* |

> [!NOTE]
> The **JellyHA Library Card** (`custom:jellyha-library-card`) is intentionally optimized for rich visual browsing of **Movies** and **TV Shows** (posters, episodes, Next Up badges). Music, Live TV, Playlists, and BoxSets/Collections are supported natively via the **Home Assistant Media Browser** (`/media-browser`), all media player entities, and dedicated automation actions.

## Dashboard Cards at a Glance

JellyHA includes four custom Lovelace cards with full visual UI editors (Add Card -> search for "JellyHA").

### Library Card (`custom:jellyha-library-card`)

Browse movies, series, episodes, and Next Up items with Carousel, Grid, or List layouts.

```yaml
type: custom:jellyha-library-card
entity: sensor.jellyha_library
title: Jellyfin Library
layout: carousel
media_type: both
items_per_page: 3
max_pages: 5
```

Supports custom click, hold, and double-tap actions (Play in Browser, Play on Jellyfin Client, Cast, More Info, Open in Jellyfin, Play Trailer, or Run Script with complete item metadata passed automatically), configurable More Information dialog play actions (`modal_play_actions`), and **Movie Roulette** (as a Smart Inline Button or a mystery `?` Poster Tile). *(Note: "Play on Jellyfin Client" requires a remote-control capable client such as Android TV, Google TV, Fire TV, Moonfin for Android, Jellyfin Web, Desktop, Wholphin, Roku, etc).*

👉 **[See full Library Card configuration and script variables in docs/cards.md](docs/cards.md)**

### Now Playing Card (`custom:jellyha-now-playing-card`)

Display active playback status, interactive progress bars, and transport controls with dynamic blurred backdrops. Supports customizable media type badge styles (`poster`, `header`, `inline`, or `none`) and a quick **Movie Roulette** dice button while idle.

```yaml
type: custom:jellyha-now-playing-card
entity: media_player.jellyha_admin # Supports per-user or per-device media players
title: Now Playing
show_background: true
badge_style: header # 'poster' (default), 'header' (uncovered poster), 'inline' (TV shows), or 'none'
idle_backdrop_cycle: true # Enable ambient media slideshow when nothing is playing
```

👉 **[See full Now Playing Card configuration in docs/cards.md](docs/cards.md#now-playing-card-customjellyha-now-playing-card)**

### Floating Mini-Player Bar (`custom:jellyha-mini-player-card`)

Ultra-compact frosted-glass sticky bar for mobile and desktop dashboards that stays completely hidden (`0px`) when idle, floats at the bottom or top of the screen while playing, tints with the active poster's dominant color, supports Hold-to-Stop and Skip Intro/Outro, and expands on tap into a full Now Playing pop-up sheet.

```yaml
type: custom:jellyha-mini-player-card
# Leave entity empty to auto-detect any active JellyHA player
floating: true
position: bottom
```

👉 **[See Floating Mini-Player options in docs/cards.md](docs/cards.md#floating-mini-player-bar-customjellyha-mini-player-card)** · **[Examples](examples/dashboards/mini_player_cards.yaml)**

### Live TV EPG Card (`custom:jellyha-live-tv-card`)

Displays Jellyfin Live TV channels with **On Now** program titles, live progress bars, **Up Next** schedules, category badges, search, and 1-tap playback to Browser Player (with in-player EPG timeline), Chromecast, or Native Jellyfin Clients.

```yaml
type: custom:jellyha-live-tv-card
entity: sensor.jellyha_live_tv_channels
layout: list
playback_target: browser
```

👉 **[See Live TV EPG Card options in docs/cards.md](docs/cards.md#live-tv-epg-card-customjellyha-live-tv-card)** · **[Examples](examples/dashboards/live_tv_epg_cards.yaml)**

<details>
<summary><b>🔄 Migrating from Legacy Now Playing Sensors (pre-v1.3.0) to Media Players</b></summary>

<br>

Starting in **JellyHA v1.3.0**, per-user `media_player.jellyha_user_<user>` entities (and per-device `media_player.jellyha_device_<device>`) replaced the legacy `sensor.jellyha_now_playing_<user>` entities, which were **removed in v2.0.0**.

**Migrating existing cards requires changing only one line:**

```diff
type: custom:jellyha-now-playing-card
-entity: sensor.jellyha_now_playing_<user>
+entity: media_player.jellyha_user_<user>
title: Now Playing
show_background: true
```

- **Exact Visual & Feature Parity**: Identical styling, dynamic fanart backdrops, poster art, season/episode badges, ratings, and live scrubbing.
- **Identical State Values**: Outputs the same states (`playing`, `paused`, `idle`), so conditional visibility rules continue to work unchanged.
- **Direct Playback Controls**: Enables native Home Assistant media player services, physical client device tracking, and Assist voice commands.

</details>

## Media Browser

JellyHA integrates natively with Home Assistant's Media Browser:

1. Open **Media** in the Home Assistant sidebar.
2. Select **JellyHA**.
3. Choose your server (if multiple are connected).
4. Browse your media with instant 1-tap playback to your browser or Cast players (with automatic Chromecast codec detection & HLS transcoding, including Gen 1):
   - 🎬 **Movies & TV Series**: Unwatched items and Next Up episodes.
   - 📦 **Collections / BoxSets**: 1-tap playback automatically resolves and plays the first movie.
   - 📡 **Live TV Channels**: Authenticated channel logos, channel numbers, and live stream tuning.
   - 🎵 **Music & Playlists**: Artists, albums, tracks, and playlists with bit-perfect audio streaming.

*(If "Media" is not visible in the sidebar, see [Media Browser Entry Not Visible in Sidebar](docs/troubleshooting.md#media-browser-entry-not-visible-in-sidebar).)*

## Examples & Cookbook

Explore ready-to-use recipes in the dedicated **[Examples & Cookbook Library](examples/)**:

- **[Skip Intro Automatically](examples/automations/skip_intro.yaml)**: Jumps past TV show intros using segment detection.
- **[Cinema Lighting Experience](examples/automations/cinema_lighting_segments.yaml)**: Dims lights on playback and raises lights when credits roll.
- **[New Media Push Notification](examples/automations/new_movie_notification.yaml)**: Sends mobile notifications with artwork and dynamic range badges when new media is added.
- **[Play on Android TV / Wholphin (ADB)](examples/scripts/card_action_play_on_wholpin.yaml)**: Card click action to play directly on Wholphin via ADB without confirmation prompts.
- **[Cast with Custom Subtitles](examples/scripts/card_action_cast_with_subtitles.yaml)**: Routes library card clicks to Chromecast with prioritized subtitle selection (e.g. `sl, en`) and automatic WebVTT sidecar / bitmap burn-in handling.
- **[Play on Apple TV (Infuse)](examples/scripts/card_action_play_on_apple_tv.yaml)**: Routes library card clicks to Apple TV.
- **[Play on Kodi (JellyCon & Direct Path)](examples/scripts/card_action_play_on_kodi.yaml)**: Routes library card clicks to Kodi via JellyCon streaming or direct file path.
- **[System & Library Monitoring Stack](examples/dashboards/system_monitoring_card.yaml)**: Lovelace dashboard with server health, storage percentage meters, and library breakdown.

## Troubleshooting

For solutions to common issues, browser cache clearing, Android TV & Wholphin playback setup, and diagnostic logging:

👉 **[Read the complete Troubleshooting Guide in docs/troubleshooting.md](docs/troubleshooting.md)**

## Support

- [Report an issue](https://github.com/zupancicmarko/jellyha/issues)
- [Home Assistant Community](https://community.home-assistant.io/t/jellyha-jellyfin-custom-integration-for-home-assistant/981271/30)

If you enjoy JellyHA and would like to support its development:

<a href="https://www.buymeacoffee.com/zupancicmarko" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="60" /></a>

## Acknowledgments

This project was developed with the assistance of AI.

## License

MIT

## Disclaimer

**Personal Use Only**  
This integration is provided as a neutral interface for your private media library. JellyHA does not provide, facilitate, or encourage the use of unauthorized or pirated content. By using this software, you agree that you are solely responsible for the legality of the media you host and stream.

[marketplace-badge]: https://img.shields.io/badge/Home%20Assistant-Marketplace-41BDF5.svg
[marketplace-url]: https://www.home-assistant.io/integrations/marketplace/
[release-badge]: https://img.shields.io/github/v/release/zupancicmarko/jellyha
[release-url]: https://github.com/zupancicmarko/jellyha/releases
[my-ha-badge]: https://my.home-assistant.io/badges/config_flow_start.svg
[my-ha-url]: https://my.home-assistant.io/redirect/config_flow_start?domain=jellyha
[coffee-badge]: https://img.shields.io/badge/Buy%20Me%20A%20Coffee-Donate-yellow.svg?logo=buy-me-a-coffee
[coffee-url]: https://www.buymeacoffee.com/zupancicmarko
