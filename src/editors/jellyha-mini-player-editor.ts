/**
 * JellyHA Floating Mini-Player Card Visual Editor
 */

import { LitElement, html, css, TemplateResult, nothing } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import { HomeAssistant, JellyHAMiniPlayerCardConfig } from '../shared/types';

@customElement('jellyha-mini-player-editor')
export class JellyHAMiniPlayerEditor extends LitElement {
    @property({ attribute: false }) public hass!: HomeAssistant;
    @state() private _config!: JellyHAMiniPlayerCardConfig;

    public setConfig(config: JellyHAMiniPlayerCardConfig): void {
        this._config = { ...config };
    }

    private _updateConfig(key: keyof JellyHAMiniPlayerCardConfig, value: unknown): void {
        if (!this._config) return;
        const next: JellyHAMiniPlayerCardConfig = { ...this._config, [key]: value };
        this._config = next;
        this.dispatchEvent(
            new CustomEvent('config-changed', {
                detail: { config: next },
                bubbles: true,
                composed: true,
            })
        );
    }

    private _renderSwitch(
        label: string,
        checked: boolean,
        key: keyof JellyHAMiniPlayerCardConfig
    ): TemplateResult {
        return html`
            <label class="switch-row">
                <ha-switch
                    .checked=${checked}
                    @change=${(e: Event) =>
                        this._updateConfig(key, (e.target as HTMLInputElement).checked)}
                ></ha-switch>
                <span class="switch-label">${label}</span>
            </label>
        `;
    }

    protected render(): TemplateResult {
        if (!this.hass || !this._config) return html``;

        const floating = this._config.floating !== false;
        const position = this._config.position === 'top' ? 'top' : 'bottom';
        const showVolume = Boolean(this._config.show_volume);
        const showPower = Boolean(this._config.show_power_button);

        return html`
            <div class="editor-container">
                <ha-expansion-panel outlined expanded>
                    <div slot="header" class="panel-header">
                        <ha-icon icon="mdi:dock-bottom"></ha-icon>
                        <div class="panel-header-text">
                            <span class="panel-title">Player & Position</span>
                            <span class="panel-summary">
                                ${floating ? `Floating (${position})` : 'Inline'} · ${this._config.entity || 'Auto-detect JellyHA players'}
                            </span>
                        </div>
                    </div>
                    <div class="panel-body">
                        <ha-selector
                            .hass=${this.hass}
                            .label=${'Media Player (Leave empty to auto-detect any active JellyHA player)'}
                            .value=${this._config.entity || ''}
                            .selector=${{
                                entity: {
                                    filter: [{ integration: 'jellyha', domain: 'media_player' }],
                                },
                            }}
                            @value-changed=${(e: CustomEvent) =>
                                this._updateConfig('entity', e.detail.value || undefined)}
                        ></ha-selector>

                        ${this._renderSwitch('Floating Sticky Bar (Portal Overlay)', floating, 'floating')}

                        ${floating
                            ? html`
                                <ha-selector
                                    .hass=${this.hass}
                                    .label=${'Dock Position'}
                                    .value=${position}
                                    .selector=${{
                                        select: {
                                            mode: 'dropdown',
                                            options: [
                                                { value: 'bottom', label: 'Bottom of Screen' },
                                                { value: 'top', label: 'Top of Screen' },
                                            ],
                                        },
                                    }}
                                    @value-changed=${(e: CustomEvent) =>
                                        this._updateConfig('position', e.detail.value)}
                                ></ha-selector>

                                <ha-selector
                                    .hass=${this.hass}
                                    .label=${'Edge Offset (px — increase if you have a bottom navbar)'}
                                    .value=${this._config.bottom_offset ?? 16}
                                    .selector=${{
                                        number: {
                                            min: 0,
                                            max: 200,
                                            step: 2,
                                            unit_of_measurement: 'px',
                                            mode: 'box',
                                        },
                                    }}
                                    @value-changed=${(e: CustomEvent) =>
                                        this._updateConfig('bottom_offset', Number(e.detail.value) || 0)}
                                ></ha-selector>
                            `
                            : nothing}
                    </div>
                </ha-expansion-panel>

                <ha-expansion-panel outlined>
                    <div slot="header" class="panel-header">
                        <ha-icon icon="mdi:tune"></ha-icon>
                        <div class="panel-header-text">
                            <span class="panel-title">Mini Bar & Expanded Pop-Up</span>
                            <span class="panel-summary">
                                ${this._config.tap_to_expand !== false ? 'Tap to expand' : 'Bar only'}
                            </span>
                        </div>
                    </div>
                    <div class="panel-body">
                        ${this._renderSwitch('Tap Bar to Expand Full Now Playing Sheet', this._config.tap_to_expand !== false, 'tap_to_expand')}

                        <ha-selector
                            .hass=${this.hass}
                            .label=${'Expanded Pop-Up Style'}
                            .value=${this._config.expanded_display_mode || 'card'}
                            .selector=${{
                                select: {
                                    mode: 'dropdown',
                                    options: [
                                        { value: 'card', label: 'Card Layout' },
                                        { value: 'full_art', label: 'Full Artwork' },
                                    ],
                                },
                            }}
                            @value-changed=${(e: CustomEvent) =>
                                this._updateConfig('expanded_display_mode', e.detail.value)}
                        ></ha-selector>

                        ${this._renderSwitch('Show Live Progress Bar', this._config.show_progress !== false, 'show_progress')}
                        ${this._renderSwitch('Show Skip Intro / Outro Pill', this._config.show_skip_segment !== false, 'show_skip_segment')}

                        <ha-selector
                            .hass=${this.hass}
                            .label=${'Subtitle Content (Ordered — drag or select in order)'}
                            .value=${this._config.subtitle_items ?? ['series_episode', 'year', 'device']}
                            .selector=${{
                                select: {
                                    multiple: true,
                                    reorder: true,
                                    mode: 'dropdown',
                                    options: [
                                        { value: 'series_episode', label: 'Series & Season/Episode (or Artist)' },
                                        { value: 'episode_title', label: 'Episode Title' },
                                        { value: 'year', label: 'Release Year' },
                                        { value: 'rating', label: 'Rating (★)' },
                                        { value: 'genres', label: 'Genres' },
                                        { value: 'runtime', label: 'Runtime' },
                                        { value: 'user', label: 'User Name' },
                                        { value: 'device', label: 'Device Name' },
                                        { value: 'client', label: 'Client App' },
                                        { value: 'media_type', label: 'Media Type (Movie / Episode)' },
                                    ],
                                },
                            }}
                            @value-changed=${(e: CustomEvent) =>
                                this._updateConfig('subtitle_items', Array.isArray(e.detail.value) ? e.detail.value : [])}
                        ></ha-selector>

                        <ha-selector
                            .hass=${this.hass}
                            .label=${'Background Opacity (% — lower = more transparent glass)'}
                            .value=${this._config.background_opacity ?? 68}
                            .selector=${{
                                number: {
                                    min: 10,
                                    max: 100,
                                    step: 2,
                                    unit_of_measurement: '%',
                                    mode: 'slider',
                                },
                            }}
                            @value-changed=${(e: CustomEvent) =>
                                this._updateConfig('background_opacity', Number(e.detail.value))}
                        ></ha-selector>

                        <ha-selector
                            .hass=${this.hass}
                            .label=${'Glass Blur (px)'}
                            .value=${this._config.backdrop_blur ?? 22}
                            .selector=${{
                                number: {
                                    min: 0,
                                    max: 36,
                                    step: 2,
                                    unit_of_measurement: 'px',
                                    mode: 'slider',
                                },
                            }}
                            @value-changed=${(e: CustomEvent) =>
                                this._updateConfig('backdrop_blur', Number(e.detail.value))}
                        ></ha-selector>
                    </div>
                </ha-expansion-panel>

                <ha-expansion-panel outlined>
                    <div slot="header" class="panel-header">
                        <ha-icon icon="mdi:volume-high"></ha-icon>
                        <div class="panel-header-text">
                            <span class="panel-title">Expanded Sheet: Power, Volume & Extras</span>
                            <span class="panel-summary">
                                ${showVolume ? 'Volume On' : 'Volume Off'} · ${showPower ? 'Power On' : 'Power Off'}
                            </span>
                        </div>
                    </div>
                    <div class="panel-body">
                        ${this._renderSwitch('Show Volume Controls in Expanded Sheet', showVolume, 'show_volume')}

                        ${showVolume
                            ? html`
                                <ha-selector
                                    .hass=${this.hass}
                                    .label=${'Volume Entity (Optional — defaults to active player)'}
                                    .value=${this._config.volume_entity || ''}
                                    .selector=${{ entity: { domain: 'media_player' } }}
                                    @value-changed=${(e: CustomEvent) =>
                                        this._updateConfig('volume_entity', e.detail.value || undefined)}
                                ></ha-selector>

                                ${this._renderSwitch('Show Volume +/- Step Buttons', this._config.show_volume_step_buttons !== false, 'show_volume_step_buttons')}

                                <ha-selector
                                    .hass=${this.hass}
                                    .label=${'Volume Step (%)'}
                                    .value=${this._config.volume_step ?? 5}
                                    .selector=${{
                                        number: {
                                            min: 1,
                                            max: 25,
                                            step: 1,
                                            unit_of_measurement: '%',
                                            mode: 'box',
                                        },
                                    }}
                                    @value-changed=${(e: CustomEvent) =>
                                        this._updateConfig('volume_step', Number(e.detail.value) || 5)}
                                ></ha-selector>
                            `
                            : nothing}

                        ${this._renderSwitch('Show Power Button in Expanded Sheet', showPower, 'show_power_button')}

                        ${showPower
                            ? html`
                                <ha-selector
                                    .hass=${this.hass}
                                    .label=${'Power Entity (TV / Switch / Remote)'}
                                    .value=${this._config.power_entity || ''}
                                    .selector=${{
                                        entity: {
                                            domain: ['media_player', 'switch', 'script', 'button', 'scene', 'input_boolean'],
                                        },
                                    }}
                                    @value-changed=${(e: CustomEvent) =>
                                        this._updateConfig('power_entity', e.detail.value || undefined)}
                                ></ha-selector>

                                ${this._renderSwitch('Stop Jellyfin Playback on Power Off', this._config.stop_on_power_off !== false, 'stop_on_power_off')}
                            `
                            : nothing}

                        ${this._renderSwitch('Show Follow-Me Transfer Button', this._config.show_transfer_button !== false, 'show_transfer_button')}
                        ${this._renderSwitch('Show Audio Track Selector', this._config.show_audio_track_selector !== false, 'show_audio_track_selector')}
                    </div>
                </ha-expansion-panel>
            </div>
        `;
    }

    static styles = css`
        .editor-container {
            display: flex;
            flex-direction: column;
            gap: 12px;
        }
        .panel-header {
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .panel-header-text {
            display: flex;
            flex-direction: column;
        }
        .panel-title {
            font-weight: 600;
            font-size: 0.95rem;
        }
        .panel-summary {
            font-size: 0.78rem;
            color: var(--secondary-text-color);
        }
        .panel-body {
            display: flex;
            flex-direction: column;
            gap: 12px;
            padding: 8px 4px 4px;
        }
        .switch-row {
            display: flex;
            align-items: center;
            gap: 12px;
            cursor: pointer;
            padding: 2px 0;
        }
        .switch-label {
            font-size: 0.92rem;
            color: var(--primary-text-color);
            user-select: none;
        }
    `;
}
