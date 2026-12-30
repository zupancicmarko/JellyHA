# JellyHA — Jellyfin for Home Assistant

**v2.0.0** · [Full Changelog](https://github.com/zupancicmarko/JellyHA/blob/main/CHANGELOG.md) · [Documentation](https://github.com/zupancicmarko/JellyHA/tree/main/docs)

![JellyHA Library Card](https://github.com/zupancicmarko/JellyHA/raw/main/docs/JellyHA-Library-Grid.png)

JellyHA integrates your Jellyfin media server directly into Home Assistant with 4 custom Lovelace cards, rich media player entities, 6 official automation blueprints, and powerful automation services.

---

### 🆕 What's new in v2.0.0

- 📱 **Floating Mini-Player Bar (`custom:jellyha-mini-player-card`)** — Frosted-glass sticky bar that hides when idle, floats via a body portal while playing, tints with poster dominant color, supports Hold-to-Stop + Skip Intro/Outro, and expands into a full Now Playing pop-up sheet.
- 📡 **Live TV EPG Card (`custom:jellyha-live-tv-card`) & Browser Player EPG Timeline** — Browse Live TV channels with On Now progress, Up Next schedules, category badges, and 1-tap playback to Browser, Chromecast, or Native Jellyfin Clients.
- 🎧 **Native Audio Track Selection** ([#95](https://github.com/zupancicmarko/JellyHA/pull/95)) — Switch audio tracks via `media_player.select_sound_mode` or the automatic Now Playing Card header dropdown.
- 🏷️ **Drag-to-Reorder Metadata & Session Chips** — Customize and reorder metadata/session chips in the Library, Now Playing, and Floating Mini-Player card editors.
- 🤖 **6 Redesigned Official Blueprints** — Doorbell Pause & Auto-Resume, Auto-Skip Intro/Outro, New Media Notification, Poster Ambient Lighting, Movie Time Lights, and Kids Bedtime Stop.
- ⚠️ **Breaking Change:** Retired legacy `sensor.jellyha_now_playing_<user>` entities (deprecated since v1.3.0; automatically cleaned up on startup). Use `media_player.jellyha_user_<user>` instead.

---

### ✨ Features

- 🎬 **4 Custom Lovelace Cards** — Library (Carousel, Grid, List, Featured + Movie Roulette), Now Playing, Live TV EPG, and Floating Mini-Player
- ⏯️ **Full Playback Control** — Play, pause, stop, seek, shuffle, repeat, volume, and audio track selection via `media_player` entities
- 📡 **Chromecast & Browser Playback** — Cast with subtitle burn-in or stream directly in-dashboard with CC & Live TV EPG
- 🔍 **Search Service** — Filter by genre, studio, person, and more
- 📊 **Rich Sensors** — Library stats, storage, transcoding streams, connected clients, latest media
- 🤖 **Automation-Ready** — 6 official blueprints, segment & chapter events, HDR & poster dominant color attributes
- 🌐 **Multi-Instance** — Multiple Jellyfin servers in one HA instance

---

### 📦 Installation

1. Install via Home Assistant Marketplace (or HACS).
2. **Restart Home Assistant**.
3. Go to **Settings → Devices & Services → Add Integration → JellyHA**.
*(All 4 dashboard cards are registered automatically — no manual Lovelace resource entry required!)*

[📖 Full documentation](https://github.com/zupancicmarko/JellyHA/tree/main/docs) · [💬 Community](https://github.com/zupancicmarko/JellyHA/discussions) · [🐛 Issues](https://github.com/zupancicmarko/JellyHA/issues)
