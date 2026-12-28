/**
 * JellyHA Live TV Card Visual Editor
 */

import { LitElement, html, css, TemplateResult, nothing } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import { HomeAssistant, JellyHALiveTvCardConfig } from '../shared/types';

@customElement('jellyha-live-tv-editor')
export class JellyHALiveTvEditor extends LitElement {
    @property({ attribute: false }) public hass!: HomeAssistant;
    @state() private _config!: JellyHALiveTvCardConfig;

    public setConfig(config: JellyHALiveTvCardConfig): void {
        this._config = { ...config };
    }

    private _updateConfig(key: keyof JellyHALiveTvCardConfig, value: unknown): void {
        if (!this._config) return;
        const next: JellyHALiveTvCardConfig = { ...this._config, [key]: value };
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

        const target = this._config.playback_target || 'browser';
        const layout = this._config.layout || 'list';

        return html`
            <div class="editor-container">
                <ha-expansion-panel outlined expanded>
                    <div slot="header" class="panel-header">
                        <ha-icon icon="mdi:television-guide"></ha-icon>
                        <div class="panel-header-text">
                            <span class="panel-title">Entity & Layout</span>
                            <span class="panel-summary">${layout === 'grid' ? 'Grid' : 'List'} · ${this._config.title || 'Live TV'}</span>
                        </div>
                    </div>
                    <div class="panel-body">
                        <ha-selector
                            .hass=${this.hass}
                            .label=${'JellyHA Sensor (Optional)'}
                            .value=${this._config.entity || ''}
                            .selector=${{
                                entity: {
                                    filter: [{ integration: 'jellyha', domain: 'sensor' }],
                                },
                            }}
                            @value-changed=${(e: CustomEvent) =>
                                this._updateConfig('entity', e.detail.value || undefined)}
                        ></ha-selector>

                        <ha-textfield
                            label="Card Title"
                            .value=${this._config.title ?? 'Live TV'}
                            @input=${(e: Event) =>
                                this._updateConfig('title', (e.target as HTMLInputElement).value)}
                        ></ha-textfield>

                        <ha-selector
                            .hass=${this.hass}
                            .label=${'Layout'}
                            .value=${layout}
                            .selector=${{
                                select: {
                                    mode: 'dropdown',
                                    options: [
                                        { value: 'list', label: 'Broadcast List (Recommended)' },
                                        { value: 'grid', label: 'Channel Grid' },
                                    ],
                                },
                            }}
                            @value-changed=${(e: CustomEvent) =>
                                this._updateConfig('layout', e.detail.value)}
                        ></ha-selector>

                        <ha-textfield
                            label="Max Channels (0 = All)"
                            type="number"
                            min="0"
                            .value=${String(this._config.max_channels ?? 0)}
                            @input=${(e: Event) =>
                                this._updateConfig(
                                    'max_channels',
                                    Math.max(0, Number((e.target as HTMLInputElement).value) || 0)
                                )}
                        ></ha-textfield>
                    </div>
                </ha-expansion-panel>

                <ha-expansion-panel outlined>
                    <div slot="header" class="panel-header">
                        <ha-icon icon="mdi:filter-variant"></ha-icon>
                        <div class="panel-header-text">
                            <span class="panel-title">Guide & Filtering</span>
                            <span class="panel-summary">
                                ${this._config.show_epg_only ? 'EPG only' : 'All channels'}
                                ${this._config.favorites_only ? ' · Favorites' : ''}
                            </span>
                        </div>
                    </div>
                    <div class="panel-body">
                        <ha-formfield label="Favorites Only">
                            <ha-switch
                                .checked=${Boolean(this._config.favorites_only)}
                                @change=${(e: Event) =>
                                    this._updateConfig('favorites_only', (e.target as HTMLInputElement).checked)}
                            ></ha-switch>
                        </ha-formfield>

                        <ha-formfield label="Only Show Channels with EPG">
                            <ha-switch
                                .checked=${Boolean(this._config.show_epg_only)}
                                @change=${(e: Event) =>
                                    this._updateConfig('show_epg_only', (e.target as HTMLInputElement).checked)}
                            ></ha-switch>
                        </ha-formfield>

                        <ha-formfield label="Show Up Next Program">
                            <ha-switch
                                .checked=${this._config.show_next !== false}
                                @change=${(e: Event) =>
                                    this._updateConfig('show_next', (e.target as HTMLInputElement).checked)}
                            ></ha-switch>
                        </ha-formfield>

                        <ha-formfield label="Show Live Progress Bar">
                            <ha-switch
                                .checked=${this._config.show_progress !== false}
                                @change=${(e: Event) =>
                                    this._updateConfig('show_progress', (e.target as HTMLInputElement).checked)}
                            ></ha-switch>
                        </ha-formfield>

                        <ha-formfield label="Show Channel Numbers">
                            <ha-switch
                                .checked=${this._config.show_channel_number !== false}
                                @change=${(e: Event) =>
                                    this._updateConfig('show_channel_number', (e.target as HTMLInputElement).checked)}
                            ></ha-switch>
                        </ha-formfield>

                        <ha-formfield label="Show Search Bar">
                            <ha-switch
                                .checked=${Boolean(this._config.show_search)}
                                @change=${(e: Event) =>
                                    this._updateConfig('show_search', (e.target as HTMLInputElement).checked)}
                            ></ha-switch>
                        </ha-formfield>
                    </div>
                </ha-expansion-panel>

                <ha-expansion-panel outlined>
                    <div slot="header" class="panel-header">
                        <ha-icon icon="mdi:play-circle-outline"></ha-icon>
                        <div class="panel-header-text">
                            <span class="panel-title">Playback Target</span>
                            <span class="panel-summary">${target}</span>
                        </div>
                    </div>
                    <div class="panel-body">
                        <ha-selector
                            .hass=${this.hass}
                            .label=${'Tap Action'}
                            .value=${target}
                            .selector=${{
                                select: {
                                    mode: 'dropdown',
                                    options: [
                                        { value: 'browser', label: 'Play in Browser Player' },
                                        { value: 'cast', label: 'Cast to Chromecast / Cast Device' },
                                        { value: 'client', label: 'Play on Native Jellyfin Client' },
                                    ],
                                },
                            }}
                            @value-changed=${(e: CustomEvent) =>
                                this._updateConfig('playback_target', e.detail.value)}
                        ></ha-selector>

                        ${target === 'cast'
                            ? html`
                                <ha-selector
                                    .hass=${this.hass}
                                    .label=${'Cast Device'}
                                    .value=${this._config.cast_device || ''}
                                    .selector=${{ entity: { domain: 'media_player' } }}
                                    @value-changed=${(e: CustomEvent) =>
                                        this._updateConfig('cast_device', e.detail.value || undefined)}
                                ></ha-selector>
                            `
                            : nothing}

                        ${target === 'client'
                            ? html`
                                <ha-selector
                                    .hass=${this.hass}
                                    .label=${'Jellyfin Client Media Player'}
                                    .value=${this._config.client_device || ''}
                                    .selector=${{
                                        entity: {
                                            filter: [{ integration: 'jellyha', domain: 'media_player' }],
                                        },
                                    }}
                                    @value-changed=${(e: CustomEvent) =>
                                        this._updateConfig('client_device', e.detail.value || undefined)}
                                ></ha-selector>
                            `
                            : nothing}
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
