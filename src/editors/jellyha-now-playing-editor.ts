/**
 * Graphical editor for JellyHA Now Playing Card
 */

import { LitElement, html, TemplateResult, css } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import { JellyHANowPlayingCardConfig, HomeAssistant } from '../shared/types';
import { localize } from '../shared/localize';

// Helper function to fire events
function fireEvent(
  node: EventTarget,
  type: string,
  detail?: Record<string, unknown>
): void {
  const event = new CustomEvent(type, {
    bubbles: true,
    composed: true,
    detail,
  });
  node.dispatchEvent(event);
}

@customElement('jellyha-now-playing-editor')
export class JellyHANowPlayingEditor extends LitElement {
  @property({ attribute: false }) hass!: HomeAssistant;
  @state() private _config!: JellyHANowPlayingCardConfig;

  static styles = css`
    .form-row {
      margin-bottom: 16px;
    }
    .form-row ha-textfield,
    .form-row ha-select,
    .form-row ha-entity-picker,
    .form-row ha-selector {
      width: 100%;
    }
    .form-pair {
      display: flex;
      gap: 16px;
      margin-bottom: 16px;
    }
    .form-pair > div {
      flex: 1;
      min-width: 0;
    }
    .form-pair ha-selector,
    .form-pair ha-select,
    .form-pair ha-textfield {
      width: 100%;
    }
    .checkbox-row {
      display: flex;
      align-items: center;
      gap: 8px;
      margin-bottom: 8px;
    }
    .checkbox-pair {
      display: flex;
      gap: 16px;
      margin-bottom: 8px;
    }
    .checkbox-pair .checkbox-row {
      margin-bottom: 0;
      flex: 1;
    }
    ha-expansion-panel {
      margin-bottom: 12px;
      --expansion-panel-summary-padding: 0 16px;
      --expansion-panel-content-padding: 0;
      border-radius: var(--ha-card-border-radius, 12px);
    }
    .panel-header {
      display: flex;
      align-items: center;
      gap: 12px;
      padding: 12px 0;
      min-width: 0;
    }
    .panel-header ha-icon {
      color: var(--secondary-text-color, #888);
      flex-shrink: 0;
    }
    .panel-header-text {
      display: flex;
      flex-direction: column;
      min-width: 0;
    }
    .panel-title {
      font-weight: 500;
      font-size: 0.95rem;
      color: var(--primary-text-color);
      line-height: 1.25;
    }
    .panel-summary {
      font-size: 0.78rem;
      color: var(--secondary-text-color, #888);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      margin-top: 2px;
    }
    .panel-content {
      padding: 12px 16px 16px;
    }
    .section-divider {
      height: 1px;
      background: var(--divider-color, rgba(127, 127, 127, 0.2));
      margin: 14px 0 12px 0;
    }
    .subsection-title {
      font-weight: 500;
      font-size: 0.9rem;
      margin-bottom: 10px;
      color: var(--primary-text-color);
    }
  `;

  public setConfig(config: JellyHANowPlayingCardConfig): void {
    this._config = config;
  }

  protected render(): TemplateResult {
    if (!this.hass || !this._config) {
      return html``;
    }

    const sortByName = (a: string, b: string) => {
      const nameA = String(this.hass.states[a]?.attributes?.friendly_name || a);
      const nameB = String(this.hass.states[b]?.attributes?.friendly_name || b);
      return nameA.localeCompare(nameB);
    };

    // Available JellyHA entities: media_player (preferred), other media players, and legacy now playing sensors
    const jellyhaMediaPlayers = Object.keys(this.hass.states).filter(
      (entity) =>
        entity.startsWith('media_player.jellyha_') &&
        !entity.includes('_library_browser') &&
        !entity.endsWith('_browser')
    ).sort(sortByName);

    const otherMediaPlayers = Object.keys(this.hass.states).filter(
      (entity) =>
        entity.startsWith('media_player.') &&
        !entity.startsWith('media_player.jellyha_') &&
        !entity.includes('_library_browser') &&
        !entity.endsWith('_browser')
    ).sort(sortByName);

    const legacySensors = Object.keys(this.hass.states).filter(
      (entity) =>
        entity.startsWith('sensor.jellyha_') &&
        entity.includes('now_playing')
    ).sort(sortByName);

    const availableEntities = [
      ...jellyhaMediaPlayers.map((e) => ({
        entity: e,
        label: `${this.hass.states[e]?.attributes?.friendly_name || e} (JellyHA)`,
      })),
      ...otherMediaPlayers.map((e) => ({
        entity: e,
        label: `${this.hass.states[e]?.attributes?.friendly_name || e} (Media Player)`,
      })),
      ...legacySensors.map((e) => ({
        entity: e,
        label: `${this.hass.states[e]?.attributes?.friendly_name || e} (Legacy Sensor)`,
      })),
    ];

    // Ensure currently configured entity is always present
    if (this._config.entity && !availableEntities.some((e) => e.entity === this._config.entity)) {
      availableEntities.unshift({
        entity: this._config.entity,
        label: String(this.hass.states[this._config.entity]?.attributes?.friendly_name || this._config.entity),
      });
    }

    const lang = this.hass.locale?.language || this.hass.language;
    const labelText = localize(lang, 'editor.media_player') || 'Media Player';

    // Live 1-line summaries for native HA expansion panels
    const displayModeLabel = this._config.playing_display_mode === 'full_art'
      ? (localize(lang, 'editor.playing_display_mode_full_art') || 'Full Artwork')
      : (localize(lang, 'editor.playing_display_mode_card') || 'Card Layout');
    const appearanceSummary = [
      displayModeLabel,
      this._config.show_background !== false ? 'Backdrop' : 'No backdrop',
      this._config.show_media_type_badge !== false ? `Badge: ${this._config.badge_style || this._config.media_type_badge_style || 'poster'}` : 'No badge',
    ].join(' · ');

    const controlsParts: string[] = [];
    if (this._config.show_controls !== false) controlsParts.push('Playback');
    if (this._config.show_skip_segment !== false) controlsParts.push('Skip Intro');
    if (this._config.show_power_button !== false && this._config.show_power !== false) controlsParts.push('Power');
    if (this._config.show_volume === true || (this._config.show_volume !== false && Boolean(this._config.volume_entity))) controlsParts.push('Volume');
    const controlsSummary = controlsParts.length > 0 ? controlsParts.join(' · ') : 'Minimal';

    const idleSummary = this._config.idle_backdrop_cycle === true
      ? [
          this._config.idle_content_source || 'random',
          this._config.idle_display_mode || 'backdrop',
          ...(this._config.idle_content_source !== 'latest_movie' && this._config.idle_content_source !== 'latest_episode'
            ? [`${this._config.idle_cycle_interval || 20}s`]
            : []),
        ].join(' · ')
      : (localize(lang, 'editor.idle_off') || 'Off');

    return html`
      <div class="card-config">
        <!-- Essentials (always visible) -->
        <div class="form-row">
          <ha-selector
            .hass=${this.hass}
            .selector=${{
              select: {
                mode: 'dropdown',
                custom_value: true,
                options: availableEntities.map((item) => ({
                  value: item.entity,
                  label: item.label,
                })),
              },
            }}
            .value=${this._config.entity || ''}
            .label=${labelText}
            label="${labelText}"
            @value-changed=${this._entityChanged}
          ></ha-selector>
        </div>

        <div class="form-row">
          <ha-selector
            .hass=${this.hass}
            .selector=${{ text: {} }}
            .value=${this._config.title || ''}
            .label="${localize(lang, 'editor.title')} (Optional)"
            label="${localize(lang, 'editor.title')} (Optional)"
            @value-changed=${this._titleChanged}
          ></ha-selector>
        </div>

        <!-- Section 1: Appearance & Display -->
        <ha-expansion-panel outlined>
          <div slot="header" class="panel-header">
            <ha-icon icon="mdi:palette"></ha-icon>
            <div class="panel-header-text">
              <span class="panel-title">${localize(lang, 'editor.section_appearance') || 'Appearance & Display'}</span>
              <span class="panel-summary">${appearanceSummary}</span>
            </div>
          </div>
          <div class="panel-content">
            <div class="form-row">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
                  select: {
                    mode: 'box',
                    options: [
                      { value: 'card', label: localize(lang, 'editor.playing_display_mode_card') || 'Card Layout (Poster + Details)' },
                      { value: 'full_art', label: localize(lang, 'editor.playing_display_mode_full_art') || 'Full Artwork (Cinematic Hero)' },
                    ],
                  },
                }}
                .value=${this._config.playing_display_mode || 'card'}
                .label="${localize(lang, 'editor.playing_display_mode') || 'Playback Display Style'}"
                label="${localize(lang, 'editor.playing_display_mode') || 'Playback Display Style'}"
                @value-changed=${this._playingDisplayModeChanged}
              ></ha-selector>
            </div>

            ${(this._config.playing_display_mode === 'full_art') ? html`
              <div class="form-pair" style="margin-top: 8px;">
                <div>
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
                      select: {
                        mode: 'dropdown',
                        options: [
                          { value: 'backdrop', label: localize(lang, 'editor.playing_artwork_source_backdrop') || 'Fanart Backdrop' },
                          { value: 'poster', label: localize(lang, 'editor.playing_artwork_source_poster') || 'Poster' },
                        ],
                      },
                    }}
                    .value=${this._config.playing_artwork_source || 'backdrop'}
                    .label="${localize(lang, 'editor.playing_artwork_source') || 'Playback Artwork Image'}"
                    label="${localize(lang, 'editor.playing_artwork_source') || 'Playback Artwork Image'}"
                    @value-changed=${this._playingArtworkSourceChanged}
                  ></ha-selector>
                </div>
                <div>
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
                      select: {
                        mode: 'dropdown',
                        options: [
                          { value: 'cover', label: localize(lang, 'editor.playing_artwork_fit_cover') || 'Cover (Fill Card)' },
                          { value: 'contain', label: localize(lang, 'editor.playing_artwork_fit_contain') || 'Contain (Fit Whole Image)' },
                        ],
                      },
                    }}
                    .value=${this._config.playing_artwork_fit || 'cover'}
                    .label="${localize(lang, 'editor.playing_artwork_fit') || 'Artwork Fit'}"
                    label="${localize(lang, 'editor.playing_artwork_fit') || 'Artwork Fit'}"
                    @value-changed=${this._playingArtworkFitChanged}
                  ></ha-selector>
                </div>
              </div>
            ` : ''}

            <div class="section-divider"></div>

            <div class="checkbox-pair">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_title !== false}
                  @change=${this._showTitleChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_title')}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_subtitle !== false}
                  @change=${this._showSubtitleChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_subtitle')}</span>
              </div>
            </div>

            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.show_media_type_badge !== false}
                @change=${this._showMediaTypeBadgeChanged}
              ></ha-switch>
              <span>${localize(lang, 'editor.show_media_type_badge')}</span>
            </div>

            ${this._config.show_media_type_badge !== false ? html`
              <div class="form-row" style="margin-left: 16px; margin-top: 4px; margin-bottom: 12px;">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
                    select: {
                      mode: 'dropdown',
                      options: [
                        { value: 'poster', label: localize(lang, 'editor.badge_style_poster') },
                        { value: 'header', label: localize(lang, 'editor.badge_style_header') },
                        { value: 'inline', label: localize(lang, 'editor.badge_style_inline') },
                        { value: 'none', label: localize(lang, 'editor.badge_style_none') },
                      ],
                    },
                  }}
                  .value=${this._config.badge_style || this._config.media_type_badge_style || 'poster'}
                  .label="${localize(lang, 'editor.badge_style')}"
                  label="${localize(lang, 'editor.badge_style')}"
                  @value-changed=${this._badgeStyleChanged}
                ></ha-selector>
              </div>
            ` : ''}

            <div class="checkbox-pair">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_year !== false}
                  @change=${this._showYearChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_year')}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_genres !== false}
                  @change=${this._showGenresChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_genres')}</span>
              </div>
            </div>

            <div class="checkbox-pair">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_runtime !== false}
                  @change=${this._showRuntimeChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_runtime')}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_ratings !== false}
                  @change=${this._showRatingsChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_rating')}</span>
              </div>
            </div>

            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.show_description !== false}
                @change=${this._showDescriptionChanged}
              ></ha-switch>
              <span>${localize(lang, 'editor.show_description') || 'Show Description'}</span>
            </div>

            <div class="checkbox-pair">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_user !== false}
                  @change=${this._showUserChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_user')}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_client !== false}
                  @change=${this._showClientChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_client')}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_device_name === true}
                  @change=${this._showDeviceNameChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_device_name')}</span>
              </div>
            </div>

            <div class="checkbox-pair">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_time === true}
                  @change=${this._showTimeChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_time')}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_background !== false}
                  @change=${this._showBackgroundChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_background')}</span>
              </div>
            </div>

            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.use_series_image === true}
                @change=${this._useSeriesImageChanged}
              ></ha-switch>
              <span>${localize(lang, 'editor.use_series_image')}</span>
            </div>
          </div>
        </ha-expansion-panel>

        <!-- Section 2: Controls, Power & Volume -->
        <ha-expansion-panel outlined>
          <div slot="header" class="panel-header">
            <ha-icon icon="mdi:remote"></ha-icon>
            <div class="panel-header-text">
              <span class="panel-title">${localize(lang, 'editor.section_controls') || 'Controls, Power & Volume'}</span>
              <span class="panel-summary">${controlsSummary}</span>
            </div>
          </div>
          <div class="panel-content">
            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.show_controls !== false}
                @change=${this._showControlsChanged}
              ></ha-switch>
              <span>${localize(lang, 'editor.show_controls') || 'Show Playback Controls'}</span>
            </div>

            <div class="checkbox-pair">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_skip_segment !== false}
                  @change=${(e: Event) => this._updateConfig('show_skip_segment', (e.target as HTMLInputElement).checked)}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_skip_segment') || 'Show Skip Intro Button'}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_transfer_button !== false}
                  @change=${(e: Event) => this._updateConfig('show_transfer_button', (e.target as HTMLInputElement).checked)}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_transfer_button') || 'Show Transfer Playback'}</span>
              </div>
            </div>

            <div class="section-divider"></div>
            <div class="subsection-title">
              ${localize(lang, 'editor.power_section_title') || 'TV / Display Power'}
            </div>

            <div class="form-row">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
                  entity: {
                    domain: ['media_player', 'switch', 'script', 'button', 'scene', 'input_boolean'],
                  },
                }}
                .value=${this._config.power_entity || ''}
                .label="${localize(lang, 'editor.power_entity') || 'Power Entity (TV, Switch, Script, etc.)'}"
                label="${localize(lang, 'editor.power_entity') || 'Power Entity (TV, Switch, Script, etc.)'}"
                .helper="${localize(lang, 'editor.power_entity_helper') || 'Optional. If not set, the default selected Media Player will be used.'}"
                helper="${localize(lang, 'editor.power_entity_helper') || 'Optional. If not set, the default selected Media Player will be used.'}"
                .placeholder=${this._defaultEntityPlaceholder}
                placeholder=${this._defaultEntityPlaceholder}
                .required=${false}
                @value-changed=${this._powerEntityChanged}
              ></ha-selector>
            </div>

            <div class="form-row">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
                  entity: {},
                }}
                .value=${this._config.power_state_entity || ''}
                .label="${localize(lang, 'editor.power_state_entity') || 'Power State Entity (Optional state sensor)'}"
                label="${localize(lang, 'editor.power_state_entity') || 'Power State Entity (Optional state sensor)'}"
                .required=${false}
                @value-changed=${this._powerStateEntityChanged}
              ></ha-selector>
            </div>

            <div class="checkbox-pair">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_power_button !== false && this._config.show_power !== false}
                  @change=${this._showPowerButtonChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_power_button') || 'Show Power Button'}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.stop_on_power_off !== false}
                  @change=${this._stopOnPowerOffChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.stop_on_power_off') || 'Stop Media on Power Off'}</span>
              </div>
            </div>

            <div class="section-divider"></div>
            <div class="subsection-title">
              ${localize(lang, 'editor.volume_section_title') || 'Volume Controls'}
            </div>

            <div class="checkbox-pair">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_volume === true || (this._config.show_volume !== false && Boolean(this._config.volume_entity))}
                  @change=${this._showVolumeChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_volume') || 'Show Volume Controls'}</span>
              </div>

              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_volume_step_buttons !== false}
                  @change=${this._showVolumeStepButtonsChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_volume_step_buttons') || 'Show Step Buttons (− / +)'}</span>
              </div>
            </div>

            <div class="form-row" style="margin-top: 10px;">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
                  entity: {
                    domain: 'media_player',
                  },
                }}
                .value=${this._config.volume_entity || ''}
                .label="${localize(lang, 'editor.volume_entity') || 'Volume Entity (External AVR/Soundbar, Optional)'}"
                label="${localize(lang, 'editor.volume_entity') || 'Volume Entity (External AVR/Soundbar, Optional)'}"
                .helper="${localize(lang, 'editor.volume_entity_helper') || 'Optional. If not set, the default selected Media Player will be used.'}"
                helper="${localize(lang, 'editor.volume_entity_helper') || 'Optional. If not set, the default selected Media Player will be used.'}"
                .placeholder=${this._defaultEntityPlaceholder}
                placeholder=${this._defaultEntityPlaceholder}
                .required=${false}
                @value-changed=${this._volumeEntityChanged}
              ></ha-selector>
            </div>

            <div class="form-row" style="margin-top: 10px;">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
                  number: {
                    min: 1,
                    max: 20,
                    step: 1,
                    mode: 'box',
                  },
                }}
                .value=${this._config.volume_step ?? 5}
                .label="${localize(lang, 'editor.volume_step') || 'Volume Step %'}"
                label="${localize(lang, 'editor.volume_step') || 'Volume Step %'}"
                @value-changed=${this._volumeStepChanged}
              ></ha-selector>
            </div>
          </div>
        </ha-expansion-panel>

        <!-- Section 3: Ambient Showcase (When Idle) -->
        <ha-expansion-panel outlined>
          <div slot="header" class="panel-header">
            <ha-icon icon="mdi:image-multiple"></ha-icon>
            <div class="panel-header-text">
              <span class="panel-title">${localize(lang, 'editor.idle_section_title') || 'Ambient Showcase (When Idle)'}</span>
              <span class="panel-summary">${idleSummary}</span>
            </div>
          </div>
          <div class="panel-content">
            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.idle_backdrop_cycle === true}
                @change=${this._idleBackdropCycleChanged}
              ></ha-switch>
              <span>${localize(lang, 'editor.idle_backdrop_cycle') || 'Cycle Library Media when Idle'}</span>
            </div>

            ${this._config.idle_backdrop_cycle === true ? html`
              <div class="form-row" style="margin-top: 10px;">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
                    select: {
                      mode: 'dropdown',
                      options: [
                        { value: 'random', label: localize(lang, 'editor.idle_source_random') || 'Random Library Media' },
                        { value: 'movies', label: localize(lang, 'editor.media_type_movies') || 'Movies Only' },
                        { value: 'series', label: localize(lang, 'editor.media_type_series') || 'TV Shows Only' },
                        { value: 'recent', label: localize(lang, 'editor.idle_source_recent') || 'Recently Added' },
                        { value: 'latest_movie', label: localize(lang, 'editor.idle_source_latest_movie') || 'Latest Movie Added' },
                        { value: 'latest_episode', label: localize(lang, 'editor.idle_source_latest_episode') || 'Latest Episode Added' },
                        { value: 'latest_both', label: localize(lang, 'editor.idle_source_latest_both') || 'Alternating Latest Movie & Episode' },
                      ],
                    },
                  }}
                  .value=${
                    this._config.idle_content_source === 'movies' || (!this._config.idle_content_source && this._config.idle_media_type === 'movies')
                      ? 'movies'
                      : (this._config.idle_content_source === 'series' || (!this._config.idle_content_source && this._config.idle_media_type === 'series')
                        ? 'series'
                        : (this._config.idle_content_source || 'random'))
                  }
                  .label="${localize(lang, 'editor.idle_content_source') || 'Content to Showcase'}"
                  label="${localize(lang, 'editor.idle_content_source') || 'Content to Showcase'}"
                  @value-changed=${this._idleContentSourceChanged}
                ></ha-selector>
              </div>

              ${(this._config.idle_content_source === 'recent') ? html`
                <div class="form-row" style="margin-top: 10px;">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
                      number: {
                        min: 1,
                        max: 50,
                        step: 1,
                        mode: 'box',
                      },
                    }}
                    .value=${this._config.idle_recent_limit || 15}
                    .label="${localize(lang, 'editor.idle_recent_limit') || 'Number of Recent Items'}"
                    label="${localize(lang, 'editor.idle_recent_limit') || 'Number of Recent Items'}"
                    @value-changed=${this._idleRecentLimitChanged}
                  ></ha-selector>
                </div>
              ` : ''}

              <div class="form-row" style="margin-top: 10px;">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
                    select: {
                      mode: 'box',
                      options: [
                        { value: 'backdrop', label: localize(lang, 'editor.idle_display_mode_backdrop') || 'Full Fanart Backdrop (Screensaver)' },
                        { value: 'card', label: localize(lang, 'editor.idle_display_mode_card') || 'Card Layout (Poster + Backdrop)' },
                      ],
                    },
                  }}
                  .value=${this._config.idle_display_mode || 'backdrop'}
                  .label="${localize(lang, 'editor.idle_display_mode') || 'Display Style'}"
                  label="${localize(lang, 'editor.idle_display_mode') || 'Display Style'}"
                  @value-changed=${this._idleDisplayModeChanged}
                ></ha-selector>
              </div>

              ${(this._config.idle_content_source === 'recent') ? html`
                <div class="form-row" style="margin-top: 10px;">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
                      select: {
                        mode: 'dropdown',
                        options: [
                          { value: 'both', label: localize(lang, 'editor.media_type_both') || 'Movies & TV Shows' },
                          { value: 'movies_episodes', label: localize(lang, 'editor.media_type_movies_episodes') || 'Movies & Episodes' },
                          { value: 'movies', label: localize(lang, 'editor.media_type_movies') || 'Movies Only' },
                          { value: 'series', label: localize(lang, 'editor.media_type_series') || 'TV Shows Only' },
                          { value: 'episodes', label: localize(lang, 'editor.media_type_episodes') || 'Episodes Only' },
                        ],
                      },
                    }}
                    .value=${this._config.idle_media_type || 'both'}
                    .label="${localize(lang, 'editor.idle_media_type') || 'Media Types to Showcase'}"
                    label="${localize(lang, 'editor.idle_media_type') || 'Media Types to Showcase'}"
                    @value-changed=${this._idleMediaTypeChanged}
                  ></ha-selector>
                </div>
              ` : ''}

              ${(this._config.idle_content_source !== 'latest_movie' && this._config.idle_content_source !== 'latest_episode') ? html`
                <div class="form-row" style="margin-top: 10px;">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
                      number: {
                        min: 5,
                        max: 120,
                        step: 5,
                        mode: 'box',
                      },
                    }}
                    .value=${this._config.idle_cycle_interval || 20}
                    .label="${localize(lang, 'editor.idle_cycle_interval') || 'Cycle Interval (seconds)'}"
                    label="${localize(lang, 'editor.idle_cycle_interval') || 'Cycle Interval (seconds)'}"
                    @value-changed=${this._idleCycleIntervalChanged}
                  ></ha-selector>
                </div>
              ` : ''}
            ` : ''}
          </div>
        </ha-expansion-panel>
      </div>
    `;
  }

  private _idleBackdropCycleChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('idle_backdrop_cycle', target.checked);
  }

  private _idleContentSourceChanged(e: CustomEvent): void {
    const value = e.detail && 'value' in e.detail ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      if (value === 'movies') {
        this._updateConfig('idle_content_source', 'movies');
        this._updateConfig('idle_media_type', 'movies');
      } else if (value === 'series') {
        this._updateConfig('idle_content_source', 'series');
        this._updateConfig('idle_media_type', 'series');
      } else if (value === 'random') {
        this._updateConfig('idle_content_source', 'random');
        this._updateConfig('idle_media_type', 'both');
      } else {
        this._updateConfig('idle_content_source', value);
      }
    }
  }

  private _idleRecentLimitChanged(e: CustomEvent): void {
    const rawVal = e.detail && 'value' in e.detail ? e.detail.value : (e.target as any)?.value;
    const value = rawVal !== undefined ? Number(rawVal) : NaN;
    if (!isNaN(value)) {
      this._updateConfig('idle_recent_limit', value);
    }
  }

  private _idleDisplayModeChanged(e: CustomEvent): void {
    const value = e.detail && 'value' in e.detail ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('idle_display_mode', value);
    }
  }

  private _playingDisplayModeChanged(e: CustomEvent): void {
    const value = e.detail && 'value' in e.detail ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('playing_display_mode', value);
    }
  }

  private _playingArtworkSourceChanged(e: CustomEvent): void {
    const value = e.detail && 'value' in e.detail ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('playing_artwork_source', value);
    }
  }

  private _playingArtworkFitChanged(e: CustomEvent): void {
    const value = e.detail && 'value' in e.detail ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('playing_artwork_fit', value);
    }
  }

  private _idleMediaTypeChanged(e: CustomEvent): void {
    const value = e.detail && 'value' in e.detail ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('idle_media_type', value);
    }
  }

  private _idleCycleIntervalChanged(e: CustomEvent): void {
    const rawVal = e.detail && 'value' in e.detail ? e.detail.value : (e.target as any)?.value;
    const value = rawVal !== undefined ? Number(rawVal) : NaN;
    if (!isNaN(value)) {
      this._updateConfig('idle_cycle_interval', value);
    }
  }

  private _showControlsChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_controls', target.checked);
  }

  private _powerEntityChanged(e: CustomEvent): void {
    const value = e.detail && 'value' in e.detail ? e.detail.value : (e.target as any)?.value;
    this._updateConfig('power_entity', value || undefined);
  }

  private _powerStateEntityChanged(e: CustomEvent): void {
    const value = e.detail && 'value' in e.detail ? e.detail.value : (e.target as any)?.value;
    this._updateConfig('power_state_entity', value || undefined);
  }

  private _showPowerButtonChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_power_button', target.checked);
  }

  private _stopOnPowerOffChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('stop_on_power_off', target.checked);
  }

  private _showVolumeChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_volume', target.checked);
  }

  private _volumeEntityChanged(e: CustomEvent): void {
    const value = e.detail && 'value' in e.detail ? e.detail.value : (e.target as any)?.value;
    this._updateConfig('volume_entity', value || undefined);
  }

  private _showVolumeStepButtonsChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_volume_step_buttons', target.checked);
  }

  private _volumeStepChanged(e: CustomEvent): void {
    const rawVal = e.detail && 'value' in e.detail ? e.detail.value : (e.target as any)?.value;
    const value = rawVal !== undefined ? Number(rawVal) : NaN;
    if (!isNaN(value)) {
      this._updateConfig('volume_step', value);
    }
  }

  private _entityChanged(e: CustomEvent): void {
    const value = e.detail && 'value' in e.detail ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('entity', value);
    }
  }

  private _titleChanged(e: CustomEvent): void {
    const value = e.detail && 'value' in e.detail ? e.detail.value : (e.target as any)?.value;
    this._updateConfig('title', value || undefined);
  }

  private _showTitleChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_title', target.checked);
  }

  private _showSubtitleChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_subtitle', target.checked);
  }

  private _showMediaTypeBadgeChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_media_type_badge', target.checked);
  }

  private _badgeStyleChanged(e: CustomEvent): void {
    const value = e.detail && 'value' in e.detail ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('badge_style', value);
    }
  }

  private _showYearChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_year', target.checked);
  }

  private _showGenresChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_genres', target.checked);
  }

  private _showRatingsChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_ratings', target.checked);
  }

  private _showRuntimeChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_runtime', target.checked);
  }

  private _showDescriptionChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_description', target.checked);
  }

  private _showUserChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_user', target.checked);
  }

  private _showClientChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_client', target.checked);
  }

  private _showDeviceNameChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_device_name', target.checked);
  }

  private _showTimeChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_time', target.checked);
  }

  private _showBackgroundChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_background', target.checked);
  }

  private _useSeriesImageChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('use_series_image', target.checked);
  }

  private get _defaultEntityPlaceholder(): string {
    const entity = this._config?.entity;
    if (entity && !entity.startsWith('sensor.') && !entity.startsWith('binary_sensor.')) {
      return `Default: ${entity}`;
    }
    return '';
  }

  private _updateConfig(key: string, value: unknown): void {
    if (!this._config) {
      return;
    }

    const newConfig = { ...this._config };
    if (value === undefined || value === '') {
      delete (newConfig as any)[key];
    } else {
      (newConfig as any)[key] = value;
    }
    this._config = newConfig;

    fireEvent(this as unknown as EventTarget, 'config-changed', { config: newConfig });
  }
}

declare global {
  interface HTMLElementTagNameMap {
    'jellyha-now-playing-editor': JellyHANowPlayingEditor;
  }
}
