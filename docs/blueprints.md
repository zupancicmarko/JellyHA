# Official JellyHA Blueprints

Import any of these official Home Assistant automation blueprints in one click using **My Home Assistant**.

---

## 1. Movie Time Lights
Automatically dims room lights when playback starts, gently brightens them on pause or when closing credits (`is_last_chapter`) begin, and restores brightness when playback stops.

[![Open your Home Assistant instance and show the blueprint import dialog with a specific blueprint pre-filled.](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fzupancicmarko%2FJellyHA%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fjellyha%2Fmovie_time_lights.yaml)

---

## 2. Poster Ambient Lighting Sync
Smoothly tints RGB / WLED / Hue lights to match the dominant vibrant color of the currently playing poster (`poster_dominant_rgb`) and optionally turns them off when playback stops.

[![Open your Home Assistant instance and show the blueprint import dialog with a specific blueprint pre-filled.](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fzupancicmarko%2FJellyHA%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fjellyha%2Fposter_ambient_lighting.yaml)

---

## 3. Auto-Skip Intro & Recap
Automatically skips Intro and/or Recap segments using JellyHA's `media_segment_change` events and `jellyha.skip_segment` action (works with Jellyfin MediaSegments / Intro Skipper and chapter-based fallback).

[![Open your Home Assistant instance and show the blueprint import dialog with a specific blueprint pre-filled.](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fzupancicmarko%2FJellyHA%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fjellyha%2Fauto_skip_intro.yaml)

---

## 4. Pause on Doorbell & Auto-Resume
Pauses Jellyfin playback whenever a doorbell (or any `binary_sensor`) triggers, with an optional auto-resume after the sensor clears.

[![Open your Home Assistant instance and show the blueprint import dialog with a specific blueprint pre-filled.](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fzupancicmarko%2FJellyHA%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fjellyha%2Fpause_on_doorbell_restore.yaml)

---

## 5. New Movie / Episode Notification
Sends a mobile push notification with title, year, and poster artwork whenever a new movie or episode appears in `sensor.jellyha_latest_movie` or `sensor.jellyha_latest_episode`.

[![Open your Home Assistant instance and show the blueprint import dialog with a specific blueprint pre-filled.](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fzupancicmarko%2FJellyHA%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fjellyha%2Fnew_media_notification.yaml)

---

## 6. Kids Bedtime Stop
Stops Jellyfin playback on a chosen user or device at bedtime, with an optional warning notification and grace period before stopping.

[![Open your Home Assistant instance and show the blueprint import dialog with a specific blueprint pre-filled.](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2Fzupancicmarko%2FJellyHA%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fjellyha%2Fkids_bedtime_stop.yaml)
