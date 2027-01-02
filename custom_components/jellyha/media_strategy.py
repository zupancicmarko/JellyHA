"""Media strategy logic for JellyHA."""
from __future__ import annotations

import logging
import uuid
from typing import Any

_LOGGER = logging.getLogger(__name__)

# Smart displays whose Default Media Receiver rejects the "Modern" 1080p /
# H.264 level 4.2 / 20 Mbps HLS profile (stays idle after LOAD), but plays the
# legacy 720p / level 4.1 profile fine. Model names as reported by pychromecast.
# Google Cast Supported Media docs cap both Nest Hub (1st/2nd gen) and Nest Hub Max
# at H.264 High Profile Level 4.1 / 720p, while natively supporting FLAC audio (24-bit/96 kHz).
LEGACY_SMART_DISPLAY_MODELS = (
    "Google Nest Hub",
    "Google Home Hub",
    "Google Nest Hub Max",
)


class MediaStrategy:
    """Strategy for determining playback method and URL."""

    @staticmethod
    def analyze_media(item: dict[str, Any]) -> dict[str, Any]:
        """Analyze media item to extract codec and dimension info."""
        media_streams = item.get("MediaStreams") or []
        if not media_streams and "MediaSources" in item and item["MediaSources"]:
            media_streams = item["MediaSources"][0].get("MediaStreams", [])
        info = {
            "container": (item.get("Container") or "unknown").lower(),
            "video_codec": "unknown",
            "video_height": 0,
            "bit_depth": 8,
            "audio_codec": "unknown",
            "audio_channels": 2,
        }

        for stream in media_streams:
            if stream.get("Type") == "Video":
                info["video_codec"] = (stream.get("Codec") or "unknown").lower()
                info["video_height"] = int(stream.get("Height") or 0)
                info["bit_depth"] = int(stream.get("BitDepth") or 8)
            elif stream.get("Type") == "Audio" and stream.get("Index") == 1:
                # Assuming first audio track is main
                info["audio_codec"] = (stream.get("Codec") or "unknown").lower()
                info["audio_channels"] = int(stream.get("Channels") or 2)
        
        if info["audio_codec"] == "unknown":
             for stream in media_streams:
                if stream.get("Type") == "Audio":
                    info["audio_codec"] = (stream.get("Codec") or "unknown").lower()
                    info["audio_channels"] = int(stream.get("Channels") or 2)
                    break
        
        return info

    TEXT_SUBTITLE_CODECS = {
        "subrip", "srt", "vtt", "webvtt", "mov_text", "ass", "ssa", "text", "ttml"
    }

    @staticmethod
    def match_language(stream_lang: str | None, stream_title: str | None, target_lang: str) -> bool:
        """Check if a subtitle stream language matches a target language code or name."""
        if not target_lang:
            return False
        
        target = target_lang.strip().lower()
        if not target:
            return False

        base_groups = [
            {"sl", "slv", "slovenian", "slovenski"},
            {"en", "eng", "english"},
            {"de", "ger", "deu", "german", "deutsch"},
            {"fr", "fre", "fra", "french", "francais", "français"},
            {"es", "spa", "spanish", "espanol", "español"},
            {"it", "ita", "italian", "italiano"},
            {"nl", "dut", "nld", "dutch", "nederlands"},
            {"hr", "hrv", "croatian", "hrvatski"},
            {"sr", "srp", "serbian", "srpski"},
            {"bs", "bos", "bosnian", "bosanski"},
            {"ru", "rus", "russian"},
            {"pl", "pol", "polish", "polski"},
            {"cs", "cze", "ces", "czech"},
            {"hu", "hun", "hungarian", "magyar"},
            {"ja", "jpn", "japanese"},
            {"zh", "zho", "chi", "chinese", "zhs", "zht"},
        ]

        s_lang = (stream_lang or "").strip().lower()
        s_title = (stream_title or "").strip().lower()

        target_set = {target}
        for group in base_groups:
            if target in group:
                target_set = group
                break

        if s_lang in target_set:
            return True

        if s_lang and len(target) >= 2 and s_lang.startswith(target):
            return True

        if s_title:
            import re
            title_words = {w.lower() for w in re.findall(r'[a-zA-Z]+', s_title)}
            if any(t in title_words for t in target_set):
                return True

        return False

    @classmethod
    def is_text_subtitle(cls, stream: dict[str, Any]) -> bool:
        """Return True if subtitle stream is text-based (can be served as WebVTT)."""
        codec = (stream.get("Codec") or "").lower()
        return codec in cls.TEXT_SUBTITLE_CODECS or stream.get("IsExternal") is True

    @staticmethod
    def resolve_subtitle_stream(
        item: dict[str, Any],
        subtitle_mode: str = "auto",
        subtitle_language: str | None = None,
        user_config: dict[str, Any] | None = None,
        subtitle_index: int | None = None,
    ) -> dict[str, Any] | None:
        """Resolve the appropriate subtitle stream from an item based on strategy and user configuration."""
        streams = item.get("MediaStreams") or []
        if not streams and "MediaSources" in item and item["MediaSources"]:
            streams = item["MediaSources"][0].get("MediaStreams", [])

        sub_streams = [s for s in streams if s.get("Type") == "Subtitle"]
        if not sub_streams:
            return None

        # 1. Direct stream index override
        if subtitle_index is not None:
            for s in sub_streams:
                if s.get("Index") == subtitle_index:
                    return s
            _LOGGER.warning("Specified subtitle_index %s not found in item %s", subtitle_index, item.get("Id"))
            return None

        mode = (subtitle_mode or "auto").lower()

        # 2. None / Disabled
        if mode == "none":
            return None

        def find_by_lang(lang_code: str, forced_only: bool = False) -> dict[str, Any] | None:
            for s in sub_streams:
                if forced_only and not s.get("IsForced"):
                    continue
                if MediaStrategy.match_language(s.get("Language"), s.get("DisplayTitle"), lang_code):
                    return s
            return None

        # 3. Forced Only
        if mode == "forced_only":
            if subtitle_language:
                langs = [l.strip() for l in subtitle_language.split(",") if l.strip()]
                for l in langs:
                    found = find_by_lang(l, forced_only=True)
                    if found:
                        return found
            for s in sub_streams:
                if s.get("IsForced"):
                    return s
            return None

        # 4. Custom Prioritized Languages (e.g. "sl, en" or "slv, eng")
        if mode == "custom":
            if not subtitle_language:
                for s in sub_streams:
                    if s.get("IsDefault"):
                        return s
                return sub_streams[0] if sub_streams else None

            langs = [l.strip().lower() for l in subtitle_language.split(",") if l.strip()]
            for l in langs:
                found = find_by_lang(l)
                if found:
                    return found
            for s in sub_streams:
                if s.get("IsDefault"):
                    return s
            return None

        # 5. Auto (Jellyfin User Profile)
        # Rule: On auto, if user has no default language set in Jellyfin, fallback to English
        cfg = user_config or {}
        jf_sub_mode = cfg.get("SubtitleMode", "Default")
        jf_pref_lang = cfg.get("SubtitleLanguagePreference")
        jf_pref_audio = cfg.get("AudioLanguagePreference")

        if not jf_pref_lang:
            jf_pref_lang = "eng"

        if jf_sub_mode == "None":
            return None

        if jf_sub_mode == "OnlyForced":
            found = find_by_lang(jf_pref_lang, forced_only=True)
            if found:
                return found
            for s in sub_streams:
                if s.get("IsForced"):
                    return s
            return None

        if jf_sub_mode == "Smart":
            audio_stream = next((s for s in streams if s.get("Type") == "Audio"), None)
            audio_lang = (audio_stream.get("Language") or "").lower() if audio_stream else ""
            
            if jf_pref_audio and MediaStrategy.match_language(audio_lang, None, jf_pref_audio):
                return find_by_lang(jf_pref_lang, forced_only=True)
            if jf_pref_lang and MediaStrategy.match_language(audio_lang, None, jf_pref_lang):
                return find_by_lang(jf_pref_lang, forced_only=True)

            found = find_by_lang(jf_pref_lang)
            if found:
                return found

        # Default or Always:
        found = find_by_lang(jf_pref_lang)
        if found:
            return found

        # Fallback to English if pref_lang wasn't English
        if jf_pref_lang not in ["eng", "en"]:
            found_en = find_by_lang("eng")
            if found_en:
                return found_en

        for s in sub_streams:
            if s.get("IsDefault"):
                return s

        if jf_sub_mode == "Always" and sub_streams:
            return sub_streams[0]

        return None

    @staticmethod
    def extract_video_stream_attributes(item: dict[str, Any] | None) -> dict[str, Any]:
        """Extract dynamic range, HDR profile, and video stream metadata from a Jellyfin item."""
        empty_attrs = {
            "dynamic_range": None,
            "video_range": None,
            "video_range_type": None,
            "video_codec": None,
            "video_bit_depth": None,
            "dv_profile": None,
            "color_transfer": None,
            "color_primaries": None,
            "width": None,
            "height": None,
            "aspect_ratio": None,
            "resolution": None,
        }

        if not item:
            return empty_attrs

        streams = item.get("MediaStreams") or []
        if not streams and "MediaSources" in item and item["MediaSources"]:
            streams = item["MediaSources"][0].get("MediaStreams", [])

        video_stream = None
        for s in streams:
            if s.get("Type") == "Video":
                video_stream = s
                break

        if not video_stream:
            return empty_attrs

        raw_range = video_stream.get("VideoRange")
        raw_range_type = video_stream.get("VideoRangeType")
        color_transfer = video_stream.get("ColorTransfer")
        color_primaries = video_stream.get("ColorPrimaries")
        dv_profile = video_stream.get("DvProfile")
        codec = video_stream.get("Codec")
        bit_depth = video_stream.get("BitDepth")
        width = video_stream.get("Width")
        height = video_stream.get("Height")
        aspect_ratio = video_stream.get("AspectRatio")

        resolution = None
        if width or height:
            try:
                w = int(width or 0)
                h = int(height or 0)
                if w >= 3800 or h >= 2000:
                    resolution = "4K"
                elif w >= 1900 or h >= 1000:
                    resolution = "1080p"
                elif w >= 1200 or h >= 700:
                    resolution = "720p"
                elif h >= 480 or w >= 640:
                    resolution = "480p"
                else:
                    resolution = "SD"
            except (ValueError, TypeError):
                pass

        dynamic_range = "SDR"
        range_type_str = str(raw_range_type or "").upper()
        range_str = str(raw_range or "").upper()
        transfer_str = str(color_transfer or "").lower()

        if range_type_str.startswith("DOVI") or dv_profile is not None:
            dynamic_range = "Dolby Vision"
        elif range_type_str in ("HDR10PLUS", "HDR10+"):
            dynamic_range = "HDR10+"
        elif range_type_str == "HDR10" or transfer_str == "smpte2084":
            dynamic_range = "HDR10"
        elif range_type_str == "HLG" or transfer_str == "arib-std-b67":
            dynamic_range = "HLG"
        elif range_str == "HDR":
            dynamic_range = "HDR"
        elif range_str == "SDR" or transfer_str == "bt709":
            dynamic_range = "SDR"

        return {
            "dynamic_range": dynamic_range,
            "video_range": raw_range or ("HDR" if dynamic_range != "SDR" else "SDR"),
            "video_range_type": raw_range_type or dynamic_range,
            "video_codec": codec.lower() if codec else None,
            "video_bit_depth": bit_depth,
            "dv_profile": dv_profile,
            "color_transfer": color_transfer,
            "color_primaries": color_primaries,
            "width": width,
            "height": height,
            "aspect_ratio": aspect_ratio,
            "resolution": resolution,
        }

    @staticmethod
    def extract_audio_stream_attributes(item: dict[str, Any] | None) -> dict[str, Any]:
        """Extract audio codec, bit depth, sample rate, and hi-res quality info from a Jellyfin item."""
        empty_attrs = {
            "audio_codec": None,
            "audio_container": None,
            "bit_depth": None,
            "sample_rate": None,
            "channels": None,
            "channel_layout": None,
            "bit_rate": None,
            "is_lossless": False,
            "is_hi_res": False,
            "audio_quality_label": None,
        }

        if not item:
            return empty_attrs

        streams = item.get("MediaStreams") or []
        if not streams and "MediaSources" in item and item["MediaSources"]:
            streams = item["MediaSources"][0].get("MediaStreams", [])

        audio_stream = None
        for s in streams:
            if s.get("Type") == "Audio":
                audio_stream = s
                break

        container = (item.get("Container") or "").lower() or None
        codec = None
        bit_depth = None
        sample_rate = None
        channels = None
        channel_layout = None
        bit_rate = None

        if audio_stream:
            codec = (audio_stream.get("Codec") or "").lower() or None
            bit_depth = audio_stream.get("BitDepth")
            sample_rate = audio_stream.get("SampleRate")
            channels = audio_stream.get("Channels")
            channel_layout = audio_stream.get("ChannelLayout")
            bit_rate = audio_stream.get("BitRate")

        if not codec and container:
            codec = container

        if channels and not channel_layout:
            if channels == 1:
                channel_layout = "mono"
            elif channels == 2:
                channel_layout = "stereo"
            elif channels == 6:
                channel_layout = "5.1"
            elif channels == 8:
                channel_layout = "7.1"
            else:
                channel_layout = f"{channels}ch"

        # Lossless formats: FLAC, ALAC, WAV, DSD, DSF, DFF, AIFF, PCM, APE
        lossless_codecs = {"flac", "alac", "wav", "dsd", "dsf", "dff", "aiff", "pcm", "ape"}
        is_lossless = False
        if audio_stream and audio_stream.get("IsLossless") is True:
            is_lossless = True
        elif (codec and codec in lossless_codecs) or (container and container in lossless_codecs):
            is_lossless = True

        # Hi-Res audio: bit_depth >= 24 or sample_rate > 48000 Hz or DSD formats
        is_hi_res = False
        if (codec and codec in ("dsd", "dsf", "dff")) or (container and container in ("dsd", "dsf", "dff")):
            is_hi_res = True
            is_lossless = True
        elif bit_depth and int(bit_depth) >= 24:
            is_hi_res = True
        elif sample_rate and int(sample_rate) > 48000:
            is_hi_res = True

        # Human-readable audio quality label
        label_parts = []
        if bit_depth:
            label_parts.append(f"{bit_depth}-bit")
        if sample_rate:
            khz = sample_rate / 1000 if sample_rate >= 1000 else sample_rate
            label_parts.append(f"{khz:g} kHz")
        if codec:
            label_parts.append(codec.upper())

        quality_suffix = ""
        if is_hi_res:
            quality_suffix = " (Hi-Res Lossless)"
        elif is_lossless:
            quality_suffix = " (Lossless)"
        elif bit_rate and bit_rate > 0:
            quality_suffix = f" ({int(bit_rate / 1000)} kbps)"

        quality_label = " / ".join(label_parts[:2])
        if quality_label and len(label_parts) > 2:
            quality_label += f" {label_parts[2]}"
        elif len(label_parts) == 1:
            quality_label = label_parts[0]

        if quality_label:
            audio_quality_label = f"{quality_label}{quality_suffix}"
        elif codec:
            audio_quality_label = f"{codec.upper()}{quality_suffix}"
        else:
            audio_quality_label = None

        return {
            "audio_codec": codec,
            "audio_container": container,
            "bit_depth": bit_depth,
            "sample_rate": sample_rate,
            "channels": channels,
            "channel_layout": channel_layout,
            "bit_rate": bit_rate,
            "is_lossless": is_lossless,
            "is_hi_res": is_hi_res,
            "audio_quality_label": audio_quality_label,
        }

    @staticmethod
    def discover_chromecast_model(
        hass: Any, entity_id: str, zc: Any = None
    ) -> tuple[str, bool]:
        """Discover Chromecast model and determining legacy status via pychromecast.
        
        This method must be run in an executor (it blocks).
        """
        model_name = "Unknown"
        is_legacy = False
        
        try:
            # We are running in an executor (thread), so we can make blocking calls.
            # Accessing hass.states.get() from a thread is generally safe for reading.
            entity_state = hass.states.get(entity_id)
            if entity_state:
                friendly_name = entity_state.attributes.get("friendly_name")
                if friendly_name:
                    import pychromecast
                    kwargs: dict[str, Any] = {"discovery_timeout": 5.0}
                    if zc is not None:
                        kwargs["zeroconf_instance"] = zc
                    chromecasts, browser = pychromecast.get_listed_chromecasts(
                        [friendly_name],
                        **kwargs,
                    )
                    
                    if chromecasts:
                        cast_device = chromecasts[0]
                        model_name = cast_device.model_name
                        # Gen 1, 2, 3 all report "Chromecast". Ultra/TV are different.
                        if model_name in LEGACY_SMART_DISPLAY_MODELS:
                            is_legacy = True
                        if model_name == "Chromecast":
                            is_legacy = True
                            cast_host = getattr(getattr(cast_device, "cast_info", None), "host", None)
                            if cast_host and MediaStrategy._detect_chromecast_gen1(cast_host):
                                model_name = "Chromecast Gen 1"
                    if browser:
                        browser.stop_discovery()
                    for cc in chromecasts:
                        try:
                            cc.disconnect(blocking=False)
                        except Exception:
                            pass
        except Exception as e:
            _LOGGER.warning("Could not detect Chromecast model: %s", e)
            
        return model_name, is_legacy

    _gen1_cache: dict[str, bool] = {}

    @classmethod
    def _detect_chromecast_gen1(cls, host: str) -> bool:
        """Auto-detect Chromecast 1st Generation via local Cast eureka_info firmware revision.

        Chromecast Gen 1 (2013, EOL May 2023) is frozen on firmware 1.36.x (< 1.40),
        whereas Gen 2/3 run 1.56+. Gen 1's frozen Chrome 69 Default Media Receiver
        fails on HLS streams but plays progressive fragmented MP4 reliably.
        """
        if not host:
            return False
        if host in cls._gen1_cache:
            return cls._gen1_cache[host]

        import contextlib
        import http.client
        import ipaddress
        import json

        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            return False

        conn: http.client.HTTPConnection | None = None
        try:
            conn = http.client.HTTPConnection(str(ip_obj), 8008, timeout=2.0)
            conn.request("GET", "/setup/eureka_info?params=build_info")
            resp = conn.getresponse()
            if resp.status != 200:
                return False
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            revision = str(data.get("cast_build_revision") or "")
            parts = revision.split(".")
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                is_gen1 = (int(parts[0]), int(parts[1])) < (1, 40)
                cls._gen1_cache[host] = is_gen1
                _LOGGER.info(
                    "Detected Chromecast at %s: cast_build_revision=%s (gen1=%s)",
                    host,
                    revision,
                    is_gen1,
                )
                return is_gen1
        except Exception as err:
            _LOGGER.debug("Could not query Cast eureka_info on %s: %s", host, err)
        finally:
            if conn is not None:
                with contextlib.suppress(Exception):
                    conn.close()

        return False

    @staticmethod
    def get_playback_info(
        server_url: str,
        api_key: str,
        item_id: str,
        media_info: dict[str, Any],
        device_model: str,
        item_type: str = "Video",
        selected_sub: dict[str, Any] | None = None,
        media_source_id: str | None = None,
        user_id: str | None = None,
    ) -> dict[str, Any]:
        """Determine playback strategy and return URL/Type."""
        
        is_gen1_device = device_model == "Chromecast Gen 1"
        is_legacy_audio = device_model in ("Chromecast", "Chromecast Gen 1")
        is_legacy_video = is_legacy_audio or device_model in LEGACY_SMART_DISPLAY_MODELS
        # Alias preserved for video diagnostics logging
        is_legacy_device = is_legacy_video
        
        auth_query = f"api_key={api_key}&ApiKey={api_key}&token={api_key}&Token={api_key}"
        if user_id:
            auth_query += f"&UserId={user_id}"

        video_codec = media_info["video_codec"]
        video_height = media_info["video_height"]
        bit_depth = media_info["bit_depth"]
        audio_codec = media_info["audio_codec"]
        audio_channels = media_info["audio_channels"]
        container = media_info.get("container", "unknown")

        if item_type == "Audio":
            # Audio-specific compatibility matrix
            is_format_standard = audio_codec in ["mp3", "aac", "ac3", "wav"]
            should_direct_play = False
            
            if is_legacy_audio:
                # LEGACY Chromecasts (Gen 1/2/3): No FLAC, ALAC natively
                if is_format_standard and audio_channels <= 2 and container not in ["flac", "alac"]:
                    should_direct_play = True
            else:
                # MODERN & Smart Displays (Nest Hub / Home Hub / Hub Max): FLAC is supported natively
                should_direct_play = True
                
            if should_direct_play:
                content_type = "audio/mpeg"
                if container == "flac":
                    content_type = "audio/flac"
                elif container in ["m4a", "aac"]:
                    content_type = "audio/mp4"
                elif container in ["ogg", "oga"]:
                    content_type = "audio/ogg"
                elif container == "wav":
                    content_type = "audio/wav"
                    
                _LOGGER.info("Strategy Selected: DIRECT PLAY (Audio - %s)", content_type)
                return {
                    "media_url": f"{server_url}/Audio/{item_id}/stream?static=true&{auth_query}",
                    "content_type": content_type
                }
            elif is_gen1_device:
                # Chromecast Gen 1: use progressive MP3 stream instead of HLS
                play_session_id = uuid.uuid4().hex
                _LOGGER.info("Strategy Selected: TRANSCODE (Chromecast Gen 1 Progressive MP3)")
                media_url = (
                    f"{server_url}/Audio/{item_id}/stream.mp3"
                    f"?Static=false"
                    f"&{auth_query}"
                    f"&PlaySessionId={play_session_id}"
                    f"&DeviceId=jellyha"
                    f"&MediaSourceId={media_source_id or item_id}"
                    f"&AudioCodec=mp3"
                    f"&AudioBitrate=320000"
                    f"&TranscodingMaxAudioChannels=2"
                )
                return {
                    "media_url": media_url,
                    "content_type": "audio/mpeg",
                }
            else:
                # Force an HLS transcode for incompatible audio limits
                play_session_id = uuid.uuid4().hex
                _LOGGER.info("Strategy Selected: TRANSCODE (Legacy Audio HLS)")
                media_url = (
                    f"{server_url}/Audio/{item_id}/master.m3u8"
                    f"?{auth_query}"
                    f"&PlaySessionId={play_session_id}"
                    f"&DeviceId=jellyha"
                    f"&MediaSourceId={media_source_id or item_id}"
                    f"&AudioCodec=mp3"
                    f"&AudioBitrate=320000"
                    f"&TranscodingContainer=ts"
                    f"&TranscodingProtocol=hls"
                )
                return {
                    "media_url": media_url,
                    "content_type": "application/vnd.apple.mpegurl"
                }

        # Check Format Basics (Video)
        is_format_standard = (
            video_codec in ["h264", "avc"] and 
            bit_depth == 8 and
            audio_codec in ["aac", "mp3", "ac3"]
        )

        should_direct_play = False

        if is_legacy_device:
            # LEGACY: Strict limits (Max 720p, Max Stereo)
            if is_format_standard and video_height <= 720 and audio_channels <= 2:
                should_direct_play = True
        else:
            # MODERN: Standard limits (Max 1080p)
            if is_format_standard and video_height <= 1080:
                should_direct_play = True

        reason = (
            f"Codec={video_codec}/{audio_codec}, "
            f"H={video_height}p, Ch={audio_channels}, "
            f"Legacy={is_legacy_device}"
        )

        _LOGGER.info(
            "Media Analysis: %s | DirectPlay Decision: %s", 
            reason, should_direct_play
        )

        # Hybrid Subtitle Evaluation
        force_burn_in = False
        vtt_url = None
        sub_index = None
        sub_lang = "en"
        sub_title = "Subtitles"

        if selected_sub is not None:
            sub_index = selected_sub.get("Index")
            is_text = MediaStrategy.is_text_subtitle(selected_sub)
            sub_lang = selected_sub.get("Language") or "en"
            sub_title = selected_sub.get("DisplayTitle") or "Subtitles"

            if is_text:
                # Text subtitle: always deliver as WebVTT sidecar (0% server transcode CPU, instant playback).
                # Google Cast Default Media Receiver natively renders WebVTT over both DirectPlay and HLS streams.
                # Bypasses blocking FFmpeg subtitle extraction that causes Chromecast receivers to time out.
                ms_id = media_source_id or item_id
                vtt_url = f"{server_url}/Videos/{item_id}/{ms_id}/Subtitles/{sub_index}/Stream.vtt?{auth_query}"
            else:
                # Bitmap subtitle (PGS / VobSub / DVB): Chromecast cannot decode bitmap subtitles via WebVTT,
                # so force server-side video transcode with subtitle burn-in.
                should_direct_play = False
                force_burn_in = True

        sub_params = "&EnableSubtitlesInManifest=false"
        if selected_sub is not None and force_burn_in:
            sub_params = f"&SubtitleStreamIndex={sub_index}&SubtitleMethod=Encode"

        media_url = ""
        content_type = ""
        log_mode = ""

        if should_direct_play:
            # [A] DIRECT PLAY
            log_mode = "DIRECT (H.264)"
            if vtt_url:
                log_mode += f" + WebVTT Sidecar ({sub_lang})"
            media_url = (
                f"{server_url}/Videos/{item_id}/stream"
                f"?Static=true"
                f"&{auth_query}"
                f"&VideoCodec=h264"
                f"&AudioCodec=aac"
            )
            content_type = "video/mp4"
            
        elif is_gen1_device:
            # [B1] CHROMECAST GEN 1 TRANSCODE (Progressive Fragmented MP4)
            # Gen 1 firmware (1.36.x, Chrome 69 EOL) fails on HLS in CC1AD845,
            # but plays progressive fragmented MP4 (video/mp4) natively.
            log_mode = "TRANSCODE (Chromecast Gen 1 - Progressive MP4 720p/Stereo)"
            if force_burn_in:
                log_mode += f" + Burn-in Subtitles ({sub_lang})"
            elif vtt_url:
                log_mode += f" + WebVTT Sidecar ({sub_lang})"

            play_session_id = uuid.uuid4().hex
            media_url = (
                f"{server_url}/Videos/{item_id}/stream.mp4"
                f"?Static=false"
                f"&{auth_query}"
                f"&PlaySessionId={play_session_id}"
                f"&DeviceId=jellyha"
                f"&MediaSourceId={media_source_id or item_id}"
                f"&MaxWidth=1280"
                f"&MaxHeight=720"
                f"&VideoBitrate=8000000"
                f"&MaxStreamingBitrate=8000000"
                f"&VideoCodec=h264"
                f"&Profile=high"
                f"&Level=41"
                f"&VideoBitDepth=8"
                f"&AudioCodec=aac"
                f"&AudioBitrate=256000"
                f"&AudioSampleRate=48000"
                f"&TranscodingMaxAudioChannels=2"
                f"&CopyTimestamps=true"
                f"{sub_params}"
            )
            content_type = "video/mp4"

        elif is_legacy_device:
            # [B2] LEGACY TRANSCODE (Gen 2/3 - HLS 720p/Stereo)
            log_mode = "TRANSCODE (Legacy Gen 1 - Force 720p/Stereo)"
            if force_burn_in:
                log_mode += f" + Burn-in Subtitles ({sub_lang})"
            elif vtt_url:
                log_mode += f" + WebVTT Sidecar ({sub_lang})"
            
            play_session_id = uuid.uuid4().hex
            media_url = (
                f"{server_url}/Videos/{item_id}/master.m3u8"
                f"?{auth_query}"
                f"&PlaySessionId={play_session_id}"
                f"&DeviceId=jellyha"
                f"&MediaSourceId={media_source_id or item_id}"
                f"&Width=1280"
                f"&Height=720"
                f"&VideoBitrate=18000000"
                f"&MaxStreamingBitrate=18000000"
                f"&EncoderPreset=veryfast"
                f"&VideoCodec=h264"
                f"&h264-profile=high"
                f"&h264-level=41"
                f"&h264-videobitdepth=8"
                f"&AudioCodec=aac"
                f"&AudioBitrate=256000"
                f"&AudioSampleRate=48000"
                f"&TranscodingMaxAudioChannels=2" 
                f"&SegmentContainer=ts"
                f"&MinSegments=2"
                f"&BreakOnNonKeyFrames=False"
                f"&CopyTimestamps=true"
                f"{sub_params}"
            )
            content_type = "application/vnd.apple.mpegurl"
            
        else:
            # [C] MODERN TRANSCODE (Tuned 2026 Settings)
            log_mode = "TRANSCODE (Modern HQ)"
            if force_burn_in:
                log_mode += f" + Burn-in Subtitles ({sub_lang})"
            elif vtt_url:
                log_mode += f" + WebVTT Sidecar ({sub_lang})"
            
            play_session_id = uuid.uuid4().hex
            media_url = (
                f"{server_url}/Videos/{item_id}/master.m3u8"
                f"?{auth_query}"
                f"&PlaySessionId={play_session_id}"
                f"&DeviceId=jellyha"
                f"&MediaSourceId={media_source_id or item_id}"
                f"&MaxWidth=1920"
                f"&MaxHeight=1080"
                f"&VideoBitrate=20000000"
                f"&MaxStreamingBitrate=20000000"
                f"&EncoderPreset=medium"
                f"&VideoCodec=h264"
                f"&h264-profile=high"
                f"&h264-level=42"
                f"&h264-videobitdepth=8"
                f"&AudioCodec=aac"
                f"&AudioBitrate=320000"
                f"&TranscodingMaxAudioChannels=2"
                f"&SegmentContainer=ts"
                f"&MinSegments=2"
                f"&BreakOnNonKeyFrames=False"
                f"&CopyTimestamps=true"
                f"{sub_params}"
            )
            content_type = "application/vnd.apple.mpegurl"

        # Log
        safe_url = media_url.replace(api_key, "REDACTED")
        _LOGGER.info("Strategy Selected: %s", log_mode)
        _LOGGER.debug("Target URL: %s", safe_url)

        result: dict[str, Any] = {
            "media_url": media_url,
            "content_type": content_type,
            "log_mode": log_mode,
        }
        if vtt_url:
            result["vtt_url"] = vtt_url
            result["subtitles_lang"] = sub_lang
            result["subtitles_title"] = sub_title
        if selected_sub is not None:
            result["subtitle_stream_index"] = sub_index

        return result

    @staticmethod
    def format_audio_title(artist: str | None, name: str | None) -> str:
        """Format a clean display title as 'Artist - Song Title' stripping extensions and track prefixes."""
        import re

        clean_name = (name or "").strip()
        # Strip common audio file extensions
        clean_name = re.sub(
            r"\.(mp3|flac|m4a|aac|ogg|oga|opus|wav|alac|dsf|dff|wma)$",
            "",
            clean_name,
            flags=re.IGNORECASE,
        ).strip()

        clean_artist = (artist or "").strip()

        if clean_artist:
            # Check if name already starts with artist (e.g. "Queen - Bohemian Rhapsody")
            pattern = rf"^{re.escape(clean_artist)}\s*[-–—:]\s*"
            if re.match(pattern, clean_name, re.IGNORECASE):
                title_part = re.sub(pattern, "", clean_name, flags=re.IGNORECASE).strip()
                # Also strip any track number that might have followed the artist
                title_part = re.sub(r"^\d+[\s._-]+", "", title_part).strip()
                return f"{clean_artist} - {title_part}" if title_part else clean_name

            # Strip leading track numbers from name (e.g. "01 - Bohemian Rhapsody", "1. Bohemian Rhapsody")
            title_part = re.sub(r"^\d+[\s._-]+", "", clean_name).strip()
            if not title_part:
                title_part = clean_name

            return f"{clean_artist} - {title_part}"

        # If no artist provided, strip leading track numbers if present
        title_part = re.sub(r"^\d+[\s._-]+", "", clean_name).strip()
        return title_part or clean_name or "Unknown Track"


def _sign_path_for_cast(hass: Any, path: str, expiration: Any) -> str:
    """Sign a path using Home Assistant's persistent content user when available."""
    from homeassistant.components.http.auth import async_sign_path

    try:
        return async_sign_path(hass, path, expiration, use_content_user=True)
    except TypeError:
        return async_sign_path(hass, path, expiration)


def is_cast_media_player(hass: Any, entity_id: str | None) -> bool:
    """Return True if the given entity_id belongs to Home Assistant's Google Cast integration."""
    if not entity_id:
        return False
    try:
        from homeassistant.helpers import entity_registry as er

        registry = er.async_get(hass)
        ent = registry.async_get(entity_id) if registry else None
        if ent is not None:
            return getattr(ent, "platform", None) == "cast"
    except Exception:
        pass
    return False


def cast_model_from_registry(hass: Any, entity_id: str | None) -> str | None:
    """Return the model Home Assistant's Cast integration stored for this entity's device."""
    if not entity_id:
        return None
    try:
        from homeassistant.helpers import device_registry as dr
        from homeassistant.helpers import entity_registry as er

        ent = er.async_get(hass).async_get(entity_id)
        if ent is None or not ent.device_id:
            return None
        device = dr.async_get(hass).async_get(ent.device_id)
        model = getattr(device, "model", None) if device is not None else None
        return model if isinstance(model, str) and model else None
    except Exception:
        return None


async def async_resolve_cast_playback(
    hass: Any,
    entry_id: str,
    api: Any,
    item: dict[str, Any],
    item_id: str,
    target_entity_id: str,
    *,
    user_id: str | None = None,
    selected_sub: dict[str, Any] | None = None,
    filename: str | None = None,
) -> dict[str, Any]:
    """Resolve codec-aware, HA-proxied playback URL and MIME type for a Google Cast target.

    Returns relative Home Assistant proxy URLs (/api/jellyha/hls/... for transcoded HLS
    streams or signed /api/jellyha/stream/... for Direct Play) so Jellyfin API keys are
    never exposed and incompatible codecs (e.g. HEVC / EAC3 5.1 on Chromecast v1) are
    transcoded automatically.
    """
    from datetime import timedelta
    from urllib.parse import parse_qsl, urlencode, urlparse

    from .const import DOMAIN
    from .hls_manager import HlsSessionManager, _SENSITIVE_QUERY_KEYS

    zc = None
    try:
        from homeassistant.components import zeroconf

        zc = await zeroconf.async_get_instance(hass)
    except Exception:
        pass

    # Smart displays are identified from the device registry, which does not depend on
    # a fresh mDNS discovery (blocked on some networks, and up to 5 s per cast).
    registry_model = cast_model_from_registry(hass, target_entity_id)
    if registry_model in LEGACY_SMART_DISPLAY_MODELS:
        model_name = registry_model
    else:
        model_name, _ = await hass.async_add_executor_job(
            MediaStrategy.discover_chromecast_model, hass, target_entity_id, zc
        )
        if model_name == "Unknown" and registry_model:
            model_name = registry_model

    media_source_id = None
    if "MediaSources" in item and item["MediaSources"]:
        media_source_id = item["MediaSources"][0].get("Id")

    server_url = getattr(api, "_server_url", None) or getattr(api, "server_url", "")
    api_key = getattr(api, "_api_key", None) or getattr(api, "api_key", "") or ""
    item_type_str = item.get("Type") or "Video"

    media_info = MediaStrategy.analyze_media(item)
    raw_playback_info = MediaStrategy.get_playback_info(
        server_url,
        api_key,
        item_id,
        media_info,
        model_name,
        item_type=item_type_str,
        selected_sub=selected_sub,
        media_source_id=media_source_id,
        user_id=user_id,
    )

    playback_info = dict(raw_playback_info)
    raw_media_url = raw_playback_info.get("media_url", "")
    parsed_media = urlparse(raw_media_url)
    parsed_path = parsed_media.path.lstrip("/")

    is_progressive_transcode = "static=false" in parsed_media.query.lower()
    if parsed_path.lower().endswith(".m3u8") or is_progressive_transcode:
        # Route HLS and progressive transcodes through tokenized JellyHAHlsView
        hls_manager = hass.data.get(DOMAIN, {}).get("hls_manager")
        if not hls_manager:
            hass.data.setdefault(DOMAIN, {})
            hls_manager = HlsSessionManager(hass)
            hass.data[DOMAIN]["hls_manager"] = hls_manager

        clean_params: dict[str, str] = {}
        for k, v in parse_qsl(parsed_media.query):
            if k.lower() in _SENSITIVE_QUERY_KEYS:
                continue
            clean_params[k] = v

        play_session_id = clean_params.get("PlaySessionId") or f"cast_{item_id[:12]}"
        clean_params["PlaySessionId"] = play_session_id
        hls_session = hls_manager.create_session(
            entry_id=entry_id,
            item_id=item_id,
            play_session_id=play_session_id,
            media_source_id=str(media_source_id or item_id),
            server_url=server_url,
            api_key=api_key,
            api=api,
            device_id=clean_params.get("DeviceId", "jellyha"),
        )
        hls_rel_path = (
            parsed_path
            if parsed_path.lower().startswith(("videos/", "audio/"))
            else "master.m3u8"
        )
        proxied_media_url = (
            f"/api/jellyha/hls/{hls_session.token}/{hls_rel_path}?{urlencode(clean_params)}"
        )
    else:
        # Route DirectPlay through signed JellyHAStreamView
        stream_type = "Audio" if item_type_str == "Audio" else "Video"
        stream_path = api.get_stream_path(
            entry_id,
            item_id,
            item_type=stream_type,
            filename=filename,
        )
        proxied_media_url = _sign_path_for_cast(hass, stream_path, timedelta(hours=24))

    playback_info["media_url"] = proxied_media_url

    if (
        raw_playback_info.get("vtt_url")
        and raw_playback_info.get("subtitle_stream_index") is not None
    ):
        sub_idx = raw_playback_info["subtitle_stream_index"]
        ms_id = media_source_id or item_id
        sub_path = (
            f"/api/jellyha/subtitles/{entry_id}/{item_id}/{sub_idx}"
            f"?media_source_id={ms_id}"
        )
        playback_info["vtt_url"] = _sign_path_for_cast(hass, sub_path, timedelta(hours=24))

    return playback_info


