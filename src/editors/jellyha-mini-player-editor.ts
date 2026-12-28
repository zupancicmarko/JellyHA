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

    protected render(): TemplateResult {
        if (!this.hass || !this._config) return html``;

        const floating = this._config.floating !== false;
        const position = this._config.position === 'top' ? 'top' : 'bottom';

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

                        <ha-formfield label="Floating Sticky Bar (Portal Overlay)">
                            <ha-switch
                                .checked=${floating}
                                @change=${(e: Event) =>
                                    this._updateConfig('floating', (e.target as HTMLInputElement).checked)}
                            ></ha-switch>
                        </ha-formfield>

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

                                <ha-textfield
                                    label="Edge Offset (px — increase if you have a bottom navbar)"
                                    type="number"
                                    min="0"
                                    max="200"
                                    .value=${String(this._config.bottom_offset ?? 16)}
                                    @input=${(e: Event) =>
                                        this._updateConfig(
                                            'bottom_offset',
                                            Math.max(0, Number((e.target as HTMLInputElement).value) || 0)
                                        )}
                                ></ha-textfield>
                            `
                            : nothing}

                        <ha-formfield label="Hide When Idle">
                            <ha-switch
                                .checked=${this._config.hide_when_idle !== false}
                                @change=${(e: Event) =>
                                    this._updateConfig('hide_when_idle', (e.target as HTMLInputElement).checked)}
                            ></ha-switch>
                        </ha-formfield>
                    </div>
                </ha-expansion-panel>

                <ha-expansion-panel outlined>
                    <div slot="header" class="panel-header">
                        <ha-icon icon="mdi:tune"></ha-icon>
                        <div class="panel-header-text">
                            <span class="panel-title">Controls & Expanded Pop-Up</span>
                            <span class="panel-summary">
                                ${this._config.tap_to_expand !== false ? 'Tap to expand' : 'Bar only'}
                            </span>
                        </div>
                    </div>
                    <div class="panel-body">
                        <ha-formfield label="Tap Bar to Expand Full Now Playing Sheet">
                            <ha-switch
                                .checked=${this._config.tap_to_expand !== false}
                                @change=${(e: Event) =>
                                    this._updateConfig('tap_to_expand', (e.target as HTMLInputElement).checked)}
                            ></ha-switch>
                        </ha-formfield>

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

                        <ha-formfield label="Show Live Progress Bar">
                            <ha-switch
                                .checked=${this._config.show_progress !== false}
                                @change=${(e: Event) =>
                                    this._updateConfig('show_progress', (e.target as HTMLInputElement).checked)}
                            ></ha-switch>
                        </ha-formfield>

                        <ha-formfield label="Show Stop Button">
                            <ha-switch
                                .checked=${this._config.show_stop_button !== false}
                                @change=${(e: Event) =>
                                    this._updateConfig('show_stop_button', (e.target as HTMLInputElement).checked)}
                            ></ha-switch>
                        </ha-formfield>

                        <ha-formfield label="Show Skip Intro / Outro Pill">
                            <ha-switch
                                .checked=${this._config.show_skip_segment !== false}
                                @change=${(e: Event) =>
                                    this._updateConfig('show_skip_segment', (e.target as HTMLInputElement).checked)}
                            ></ha-switch>
                        </ha-formfield>

                        <ha-formfield label="Poster-Matched Accent Glow">
                            <ha-switch
                                .checked=${this._config.poster_accent_glow !== false}
                                @change=${(e: Event) =>
                                    this._updateConfig('poster_accent_glow', (e.target as HTMLInputElement).checked)}
                            ></ha-switch>
                        </ha-formfield>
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
        ha-textfield {
            width: 100%;
        }
    `;
}
