# Official JellyHA Blueprints

Import official Home Assistant automation blueprints in one click using **My Home Assistant**. All blueprints use `integration: jellyha` filtered pickers, native collapsible **Advanced** sections (`Home Assistant 2024.6+`), and sensible defaults.

---

## Pause on Doorbell & Auto-Resume
Pauses active Jellyfin playback on one or more JellyHA players whenever a doorbell (or any `binary_sensor`) triggers, with optional auto-resume (resuming only the players that were paused) and custom action hooks.

[![Open your Home Assistant instance and show the blueprint import dialog with a specific blueprint pre-filled.](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fzupancicmarko%2FJellyHA%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fjellyha%2Fpause_on_doorbell_restore.yaml)

---

## Auto-Skip Intro, Recap & Outro
Automatically skips Intro, Recap, and/or Outro segments using JellyHA's `media_segment_change` events and `jellyha.skip_segment` action (works with Jellyfin MediaSegments / Intro Skipper and chapter-based fallback). Supports filtering to specific JellyHA players or running across all sessions.

[![Open your Home Assistant instance and show the blueprint import dialog with a specific blueprint pre-filled.](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fzupancicmarko%2FJellyHA%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fjellyha%2Fauto_skip_intro.yaml)

---

## New Movie / Episode Notification
Sends a rich push notification with poster artwork, year, rating, and resolution/HDR badges whenever a new movie or episode appears in `sensor.jellyha_latest_movie` or `sensor.jellyha_latest_episode`. Supports multiple sensors, multiple Companion App devices, tap-to-open dashboard URLs, and custom actions (Telegram, Discord, TTS).

[![Open your Home Assistant instance and show the blueprint import dialog with a specific blueprint pre-filled.](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fzupancicmarko%2FJellyHA%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fjellyha%2Fnew_media_notification.yaml)

---

## Poster Ambient Lighting Sync
Smoothly tints RGB / WLED / Hue lights to match the dominant vibrant color (`poster_dominant_rgb`) or secondary accent (`poster_palette_rgb`) of the currently playing poster, with debounced stop behavior (turn off, reset to 2700K warm white, restore previous state, or leave as is).

[![Open your Home Assistant instance and show the blueprint import dialog with a specific blueprint pre-filled.](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fzupancicmarko%2FJellyHA%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fjellyha%2Fposter_ambient_lighting.yaml)

---

## Movie Time Lights
Automatically dims room lights when Jellyfin video playback starts (ignoring music by default), gently brightens them on pause or closing credits (`is_last_chapter`), and restores their exact previous state (`scene.create`) when playback stops — with pause/stop debouncing to prevent flicker between episodes.

[![Open your Home Assistant instance and show the blueprint import dialog with a specific blueprint pre-filled.](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fzupancicmarko%2FJellyHA%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fjellyha%2Fmovie_time_lights.yaml)

---

## Kids Bedtime Stop
Stops Jellyfin playback on chosen user(s) or device(s) at bedtime, with day-of-week scheduling, optional bedtime window enforcement (stops again if playback resumes before wake-up), Companion App warning notifications, and custom warning actions (e.g., TTS speaker announcements).

[![Open your Home Assistant instance and show the blueprint import dialog with a specific blueprint pre-filled.](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fzupancicmarko%2FJellyHA%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fjellyha%2Fkids_bedtime_stop.yaml)
