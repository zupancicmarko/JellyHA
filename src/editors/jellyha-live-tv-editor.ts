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

    private _renderSwitch(
        label: string,
        checked: boolean,
        key: keyof JellyHALiveTvCardConfig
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

                        <ha-selector
                            .hass=${this.hass}
                            .label=${'Card Title'}
                            .value=${this._config.title ?? 'Live TV'}
                            .selector=${{ text: {} }}
                            @value-changed=${(e: CustomEvent) =>
                                this._updateConfig('title', e.detail.value ?? '')}
                        ></ha-selector>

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

                        <ha-selector
                            .hass=${this.hass}
                            .label=${'Max Channels (0 = All)'}
                            .value=${this._config.max_channels ?? 0}
                            .selector=${{
                                number: {
                                    min: 0,
                                    max: 200,
                                    step: 1,
                                    mode: 'box',
                                },
                            }}
                            @value-changed=${(e: CustomEvent) =>
                                this._updateConfig('max_channels', Math.max(0, Number(e.detail.value) || 0))}
                        ></ha-selector>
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
                        ${this._renderSwitch('Favorites Only', Boolean(this._config.favorites_only), 'favorites_only')}
                        ${this._renderSwitch('Only Show Channels with EPG', Boolean(this._config.show_epg_only), 'show_epg_only')}
                        ${this._renderSwitch('Show Up Next Program', this._config.show_next !== false, 'show_next')}
                        ${this._renderSwitch('Show Live Progress Bar', this._config.show_progress !== false, 'show_progress')}
                        ${this._renderSwitch('Show Channel Numbers', this._config.show_channel_number !== false, 'show_channel_number')}
                        ${this._renderSwitch('Show Search Bar', Boolean(this._config.show_search), 'show_search')}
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
