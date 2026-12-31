/**
 * Graphical editor for JellyHA Library Card
 */

import { LitElement, html, TemplateResult, css, nothing } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import { JellyHALibraryCardConfig, HomeAssistant, PlayTarget } from '../shared/types';
import { getScriptDefaultName } from '../shared/utils';
import { localize } from '../shared/localize';
import { serverBrandText } from '../shared/server-brand';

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

@customElement('jellyha-library-editor')
export class JellyHALibraryEditor extends LitElement {
  @property({ attribute: false }) hass!: HomeAssistant;
  @state() private _config!: JellyHALibraryCardConfig;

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
    .checkbox-row {
      display: flex;
      align-items: center;
      gap: 8px;
      margin-bottom: 8px;
    }
    .side-by-side {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 16px;
      margin-bottom: 16px;
    }
    .side-by-side > .form-row {
      margin-bottom: 0;
    }
    .side-by-side > .checkbox-row {
      margin-bottom: 0;
      align-self: center;
    }
    .side-by-side > .form-row.double-tap-aligned {
      margin-top: 24px;
      align-self: end;
    }
    .helper-text {
      font-size: 0.8rem;
      color: var(--secondary-text-color, #888);
      margin-top: 4px;
      margin-left: 32px;
      line-height: 1.3;
    }
    .helper-text a {
      color: var(--primary-color, #03a9f4);
      text-decoration: none;
      font-weight: 500;
    }
    .helper-text a:hover {
      text-decoration: underline;
    }
    .warning-banner {
      margin-top: 8px;
      padding: 8px 12px;
      background: rgba(255, 152, 0, 0.12);
      border: 1px solid rgba(255, 152, 0, 0.35);
      border-radius: 8px;
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 0.85rem;
      color: var(--primary-text-color, #fff);
    }
    .warning-banner ha-icon {
      --mdc-icon-size: 20px;
      color: #ff9800;
      flex-shrink: 0;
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
      margin: 14px 0;
    }
  `;

  public setConfig(config: JellyHALibraryCardConfig): void {
    this._config = config;
  }

  protected render(): TemplateResult {
    if (!this.hass || !this._config) {
      return html``;
    }

    const clickAction = this._config.click_action || 'more-info';
    const holdAction = this._config.hold_action || 'jellyfin';
    const doubleTapAction = this._config.double_tap_action || 'none';
    const isCastActive = clickAction === 'cast' || holdAction === 'cast' || doubleTapAction === 'cast';
    const isClientActive = clickAction === 'play-client' || holdAction === 'play-client' || doubleTapAction === 'play-client';

    const lang = this.hass.locale?.language || this.hass.language;

    // Filter available library entities
    const librarySensors = Object.keys(this.hass.states || {}).filter(
      (entity) =>
        entity.startsWith('sensor.') &&
        (entity.endsWith('_library') || entity === 'sensor.jellyha_library') &&
        (entity.includes('jellyha') || this.hass.states[entity]?.attributes?.integration === 'jellyha')
    );
    if (this._config.entity && !librarySensors.includes(this._config.entity)) {
      librarySensors.unshift(this._config.entity);
    }

    // Determine label for columns/rows slider
    const isHorizontalGrid = this._config.layout === 'grid' &&
      this._config.enable_pagination === false &&
      (this._config.auto_swipe_interval || 0) > 0;
    const columnsLabel = isHorizontalGrid ? localize(lang, 'editor.rows') : localize(lang, 'editor.columns');

    // Live 1-line summaries for native HA expansion panels
    const mediaTypeLabel = localize(lang, `editor.media_type_${this._config.media_type || 'both'}`) || (this._config.media_type || 'both');
    const contentSummaryParts = [mediaTypeLabel];
    if (this._config.status_filter && this._config.status_filter !== 'all') {
      contentSummaryParts.push(localize(lang, `editor.filter_${this._config.status_filter}`) || this._config.status_filter);
    }
    if (this._config.filter_favorites) {
      contentSummaryParts.push(localize(lang, 'editor.filter_favorites') || 'Favorites');
    }
    if (this._config.filter_newly_added) {
      contentSummaryParts.push(localize(lang, 'editor.filter_new_items') || 'New');
    }
    const contentSummary = contentSummaryParts.join(' · ');

    const appearanceSummaryParts = [
      `${this._config.items_per_page ?? 5}/page`,
      this._config.enable_pagination !== false ? 'Pagination' : 'Continuous',
    ];
    if (this._config.show_search) appearanceSummaryParts.push('Search');
    if (this._config.show_roulette) appearanceSummaryParts.push('Roulette');
    const appearanceSummary = appearanceSummaryParts.join(' · ');

    const interactionsSummary = [
      `Tap: ${localize(lang, `editor.action_${clickAction.replace('-', '_')}`) || clickAction}`,
      `Hold: ${localize(lang, `editor.action_${holdAction.replace('-', '_')}`) || holdAction}`,
    ].join(' · ');

    return html`
      <div class="card-config">
        <!-- Essentials (always visible) -->
        <div class="form-row">
          <ha-selector
            .hass=${this.hass}
            .selector=${{
              entity: {
                domain: 'sensor',
                ...(librarySensors.length > 0 ? { include_entities: librarySensors } : {}),
              },
            }}
            .value=${this._config.entity}
            label="${localize(lang, 'editor.entity')}"
            @value-changed=${this._entityChanged}
          ></ha-selector>
        </div>

        <div class="form-row">
          <ha-selector
            .hass=${this.hass}
            .selector=${{ text: {} }}
            .value=${this._config.title || ''}
            .label=${localize(lang, 'editor.title')}
            label="${localize(lang, 'editor.title')}"
            @value-changed=${this._titleChanged}
          ></ha-selector>
        </div>

        <div class="form-row">
          <ha-selector
            .hass=${this.hass}
            .selector=${{
              select: {
                mode: 'box',
                options: [
                  { value: 'carousel', label: localize(lang, 'editor.layout_carousel') },
                  { value: 'grid', label: localize(lang, 'editor.layout_grid') },
                  { value: 'list', label: localize(lang, 'editor.layout_list') },
                  { value: 'featured', label: localize(lang, 'editor.layout_featured') },
                ],
              },
            }}
            .value=${this._config.layout || 'carousel'}
            .label=${localize(lang, 'editor.layout')}
            label="${localize(lang, 'editor.layout')}"
            @value-changed=${this._layoutChanged}
          ></ha-selector>
        </div>

        <!-- Section 1: Content & Filters -->
        <ha-expansion-panel outlined>
          <div slot="header" class="panel-header">
            <ha-icon icon="mdi:filter-variant"></ha-icon>
            <div class="panel-header-text">
              <span class="panel-title">${localize(lang, 'editor.section_content') || 'Content & Filters'}</span>
              <span class="panel-summary">${contentSummary}</span>
            </div>
          </div>
          <div class="panel-content">
            <div class="form-row">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
                  select: {
                    mode: 'dropdown',
                    options: [
                      { value: 'both', label: localize(lang, 'editor.media_type_both') },
                      { value: 'movies', label: localize(lang, 'editor.media_type_movies') },
                      { value: 'series', label: localize(lang, 'editor.media_type_series') },
                      { value: 'next_up', label: localize(lang, 'editor.media_type_next_up') },
                    ],
                  },
                }}
                .value=${this._config.media_type || 'both'}
                .label=${localize(lang, 'editor.media_type')}
                label="${localize(lang, 'editor.media_type')}"
                @value-changed=${this._mediaTypeChanged}
              ></ha-selector>
            </div>

            ${(this._config.media_type === 'series' || this._config.media_type === 'both' || !this._config.media_type)
            ? html`
              <div class="side-by-side">
                <div class="form-row">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
                      select: {
                        mode: 'dropdown',
                        options: [
                          { value: 'series', label: localize(lang, 'editor.tv_content_series') },
                          { value: 'episodes', label: localize(lang, 'editor.tv_content_episodes') },
                        ],
                      },
                    }}
                    .value=${this._config.tv_content || 'series'}
                    .label=${localize(lang, 'editor.tv_content')}
                    label="${localize(lang, 'editor.tv_content')}"
                    @value-changed=${this._tvContentChanged}
                  ></ha-selector>
                </div>
                ${this._config.tv_content === 'episodes'
                ? html`
                  <div class="checkbox-row">
                    <ha-switch
                      .checked=${this._config.use_series_image === true}
                      @change=${this._useSeriesImageChanged}
                    ></ha-switch>
                    <span>${localize(lang, 'editor.use_series_image')}</span>
                  </div>
                `
                : nothing}
              </div>
            `
            : ''}

            ${this._config.media_type === 'next_up'
            ? html`
              <div class="checkbox-row" style="margin-bottom: 16px;">
                <ha-switch
                  .checked=${this._config.use_series_image === true}
                  @change=${this._useSeriesImageChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.use_series_image')}</span>
              </div>
            `
            : ''}

            ${this._config.media_type !== 'next_up'
            ? html`
                <div class="form-row">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
                      select: {
                        mode: 'dropdown',
                        options: [
                          { value: 'date_added_desc', label: localize(lang, 'editor.sort_date_added_desc') },
                          { value: 'date_added_asc', label: localize(lang, 'editor.sort_date_added_asc') },
                          { value: 'title_asc', label: localize(lang, 'editor.sort_title_asc') },
                          { value: 'title_desc', label: localize(lang, 'editor.sort_title_desc') },
                          { value: 'year_desc', label: localize(lang, 'editor.sort_year_desc') },
                          { value: 'year_asc', label: localize(lang, 'editor.sort_year_asc') },
                          { value: 'last_played_desc', label: localize(lang, 'editor.sort_last_played_desc') },
                          { value: 'last_played_asc', label: localize(lang, 'editor.sort_last_played_asc') },
                        ],
                      },
                    }}
                    .value=${this._config.sort_option || 'date_added_desc'}
                    .label=${localize(lang, 'editor.sort_order')}
                    label="${localize(lang, 'editor.sort_order')}"
                    @value-changed=${this._sortOptionChanged}
                  ></ha-selector>
                </div>
              `
            : ''}

            <div class="side-by-side">
              <div class="form-row">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
                    select: {
                      mode: 'dropdown',
                      options: [
                        { value: 'all', label: localize(lang, 'editor.filter_all') },
                        { value: 'unwatched', label: localize(lang, 'editor.filter_unwatched') },
                        { value: 'watched', label: localize(lang, 'editor.filter_watched') },
                      ],
                    },
                  }}
                  .value=${this._config.status_filter || 'all'}
                  .label=${localize(lang, 'editor.filter_watch_status')}
                  label="${localize(lang, 'editor.filter_watch_status')}"
                  @value-changed=${this._statusFilterChanged}
                ></ha-selector>
              </div>

              <div class="form-row">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
                    number: {
                      min: 0,
                      max: 30,
                      mode: 'box',
                      unit_of_measurement: 'days',
                    },
                  }}
                  .value=${this._config.new_badge_days !== undefined && this._config.new_badge_days !== null ? this._config.new_badge_days : 3}
                  .label=${localize(lang, 'editor.new_badge_days')}
                  label="${localize(lang, 'editor.new_badge_days')}"
                  @value-changed=${this._newBadgeDaysChanged}
                ></ha-selector>
              </div>
            </div>

            <div class="side-by-side">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.filter_favorites === true}
                  @change=${this._filterFavoritesChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.filter_favorites')}</span>
              </div>

              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.filter_newly_added === true}
                  @change=${this._filterNewlyAddedChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.filter_new_items')}</span>
              </div>
            </div>
          </div>
        </ha-expansion-panel>

        <!-- Section 2: Appearance & Display -->
        <ha-expansion-panel outlined>
          <div slot="header" class="panel-header">
            <ha-icon icon="mdi:palette"></ha-icon>
            <div class="panel-header-text">
              <span class="panel-title">${localize(lang, 'editor.section_appearance') || 'Appearance & Display'}</span>
              <span class="panel-summary">${appearanceSummary}</span>
            </div>
          </div>
          <div class="panel-content">
            ${(!this._config.layout || this._config.layout === 'carousel')
            ? html`
              <div class="form-row">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
                    select: {
                      mode: 'dropdown',
                      options: [
                        { value: 'center', label: localize(lang, 'editor.alignment_center') || 'Center' },
                        { value: 'left', label: localize(lang, 'editor.alignment_left') || 'Left' },
                      ],
                    },
                  }}
                  .value=${this._config.horizontal_alignment || 'center'}
                  .label=${localize(lang, 'editor.horizontal_alignment') || 'Carousel Alignment'}
                  label="${localize(lang, 'editor.horizontal_alignment') || 'Carousel Alignment'}"
                  @value-changed=${this._horizontalAlignmentChanged}
                ></ha-selector>
              </div>
            `
            : ''}

            ${this._config.layout === 'grid' || this._config.layout === 'list' || this._config.layout === 'featured'
            ? html`
                  <div class="form-row">
                    <ha-selector
                      .hass=${this.hass}
                      .selector=${{
                        number: {
                          min: 1,
                          max: this._config.layout === 'featured' ? 4 : (this._config.layout === 'list' ? 8 : 12),
                          mode: 'slider',
                        },
                      }}
                      .value=${this._config.columns || 1}
                      .label=${this._config.layout === 'featured'
                        ? `${localize(lang, 'editor.columns')}: ${this._config.columns || 1}`
                        : `${columnsLabel}: ${(this._config.columns || 1) === 1 ? localize(lang, 'editor.auto') : this._config.columns}`}
                      label="${this._config.layout === 'featured'
                        ? `${localize(lang, 'editor.columns')}: ${this._config.columns || 1}`
                        : `${columnsLabel}: ${(this._config.columns || 1) === 1 ? localize(lang, 'editor.auto') : this._config.columns}`}"
                      @value-changed=${this._columnsChanged}
                    ></ha-selector>
                  </div>
                  ${this._config.layout === 'featured' ? html`
                    <div class="helper-text" style="margin-top: -8px; margin-bottom: 12px;">
                      ${localize(lang, 'editor.featured_columns_helper')}
                    </div>
                    <div class="form-row">
                      <ha-selector
                        .hass=${this.hass}
                        .selector=${{
                          number: {
                            min: 2,
                            max: 3,
                            mode: 'slider',
                          },
                        }}
                        .value=${this._config.rows || 3}
                        .label=${`${localize(lang, 'editor.featured_rows') || 'Rows'}: ${this._config.rows || 3}`}
                        label="${`${localize(lang, 'editor.featured_rows') || 'Rows'}: ${this._config.rows || 3}`}"
                        @value-changed=${this._rowsChanged}
                      ></ha-selector>
                    </div>
                    <div class="helper-text" style="margin-top: -8px; margin-bottom: 12px;">
                      ${localize(lang, 'editor.featured_rows_helper')}
                    </div>
                  ` : ''}
                `
              : ''}

            ${this._config.layout === 'featured'
            ? html`
                <div class="form-row">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
                      number: {
                        min: 0,
                        max: 20,
                        mode: 'box',
                      },
                    }}
                    .value=${this._config.max_pages !== undefined && this._config.max_pages !== null ? this._config.max_pages : 5}
                    .label=${localize(lang, 'editor.max_pages')}
                    label="${localize(lang, 'editor.max_pages')}"
                    @value-changed=${this._maxPagesChanged}
                  ></ha-selector>
                </div>
              `
            : html`
                <div class="side-by-side">
                  <div class="form-row">
                    <ha-selector
                      .hass=${this.hass}
                      .selector=${{
                        number: {
                          min: 1,
                          max: 50,
                          mode: 'box',
                        },
                      }}
                      .value=${this._config.items_per_page !== undefined && this._config.items_per_page !== null ? this._config.items_per_page : 5}
                      .label=${localize(lang, 'editor.items_per_page')}
                      label="${localize(lang, 'editor.items_per_page')}"
                      @value-changed=${this._itemsPerPageChanged}
                    ></ha-selector>
                  </div>

                  <div class="form-row">
                    <ha-selector
                      .hass=${this.hass}
                      .selector=${{
                        number: {
                          min: 0,
                          max: 20,
                          mode: 'box',
                        },
                      }}
                      .value=${this._config.max_pages !== undefined && this._config.max_pages !== null ? this._config.max_pages : 5}
                      .label=${localize(lang, 'editor.max_pages')}
                      label="${localize(lang, 'editor.max_pages')}"
                      @value-changed=${this._maxPagesChanged}
                    ></ha-selector>
                  </div>
                </div>
              `}

            <div class="form-row">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
                  number: {
                    min: 0,
                    max: 60,
                    mode: 'box',
                    unit_of_measurement: 's',
                  },
                }}
                .value=${this._config.auto_swipe_interval !== undefined && this._config.auto_swipe_interval !== null ? this._config.auto_swipe_interval : 0}
                .label=${localize(lang, 'editor.auto_swipe')}
                label="${localize(lang, 'editor.auto_swipe')}"
                @value-changed=${this._autoSwipeIntervalChanged}
              ></ha-selector>
            </div>

            <div class="side-by-side">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.enable_pagination !== false}
                  @change=${this._enablePaginationChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.enable_pagination')}</span>
              </div>

              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_pagination_dots !== false}
                  @change=${this._showPaginationDotsChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_pagination_dots')}</span>
              </div>
            </div>

            <div class="section-divider"></div>

            <div class="side-by-side">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_title !== false}
                  @change=${this._showTitleChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_title')}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_year !== false}
                  @change=${this._showYearChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_year')}</span>
              </div>
            </div>

            <div class="side-by-side">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_ratings !== false}
                  @change=${this._showRatingsChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_rating')}</span>
              </div>
              ${this._isRuntimeOptionVisible()
                ? html`
                  <div class="checkbox-row">
                    <ha-switch
                      .checked=${this._config.show_runtime !== false}
                      @change=${this._showRuntimeChanged}
                    ></ha-switch>
                    <span>${localize(lang, 'editor.show_runtime')}</span>
                  </div>
                `
                : html`<div></div>`}
            </div>

            <div class="side-by-side">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_date_added === true}
                  @change=${this._showDateAddedChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_date_added')}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_genres !== false}
                  @change=${this._showGenresChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_genres')}</span>
              </div>
            </div>

            <div class="side-by-side">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_description_on_hover !== false}
                  @change=${this._showDescriptionOnHoverChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_description')}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_media_type_badge !== false}
                  @change=${this._showMediaTypeBadgeChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_media_type_badge')}</span>
              </div>
            </div>

            <div class="side-by-side">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_watched_status !== false}
                  @change=${this._showWatchedStatusChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_watched_status')}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_search === true}
                  @change=${this._showSearchChanged}
                ></ha-switch>
                <span>${localize(lang, 'editor.show_search')}</span>
              </div>
            </div>

            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.show_roulette === true}
                @change=${this._showRouletteChanged}
              ></ha-switch>
              <span>${localize(lang, 'editor.show_roulette') || 'Show Movie Roulette Button'}</span>
            </div>

            ${this._config.show_roulette === true
              ? html`
                  <div class="form-row" style="margin-left: 16px; margin-top: 4px; margin-bottom: 12px;">
                    <ha-selector
                      .hass=${this.hass}
                      .selector=${{
                        select: {
                          mode: 'box',
                          options: [
                            { value: 'button', label: localize(lang, 'editor.roulette_style_button') || 'Smart Inline Button' },
                            { value: 'tile', label: localize(lang, 'editor.roulette_style_tile') || 'Roulette Poster Tile' },
                          ],
                        },
                      }}
                      .value=${this._config.roulette_style || 'button'}
                      .label=${localize(lang, 'editor.roulette_style') || 'Roulette Placement'}
                      label="${localize(lang, 'editor.roulette_style') || 'Roulette Placement'}"
                      @value-changed=${this._rouletteStyleChanged}
                    ></ha-selector>
                  </div>
                `
              : ''}

            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.show_spotlight !== false}
                @change=${this._showSpotlightChanged}
              ></ha-switch>
              <span>${localize(lang, 'editor.show_spotlight') || 'Show Spotlight Effect'}</span>
            </div>

            ${(this._config.layout === 'list' || this._config.layout === 'featured')
            ? html`
                <div class="checkbox-row" style="margin-bottom: 4px;">
                  <ha-switch
                    .checked=${this._config.show_card_backdrop !== undefined
                      ? this._config.show_card_backdrop !== false
                      : (this._config.layout === 'featured' ? this._config.featured_queue_backdrop !== false : true)}
                    @change=${this._showCardBackdropChanged}
                  ></ha-switch>
                  <span>${localize(lang, 'editor.show_card_backdrop')}</span>
                </div>
                <div class="helper-text" style="margin-bottom: 12px;">
                  ${localize(lang, 'editor.show_card_backdrop_helper')}
                </div>
              `
            : ''}
          </div>
        </ha-expansion-panel>

        <!-- Section 3: Interactions & Playback -->
        <ha-expansion-panel outlined>
          <div slot="header" class="panel-header">
            <ha-icon icon="mdi:gesture-tap"></ha-icon>
            <div class="panel-header-text">
              <span class="panel-title">${localize(lang, 'editor.section_interactions') || 'Interactions & Playback'}</span>
              <span class="panel-summary">${interactionsSummary}</span>
            </div>
          </div>
          <div class="panel-content">
            <div class="side-by-side">
              <div class="form-row">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
                    select: {
                      mode: 'dropdown',
                      options: [
                        { value: 'jellyfin', label: serverBrandText(localize(lang, 'editor.action_jellyfin'), this.hass, this._config?.entity, undefined, this._config?.default_client_device) },
                        { value: 'play-browser', label: localize(lang, 'editor.action_play_browser') },
                        { value: 'play-client', label: serverBrandText(localize(lang, 'editor.action_play_client'), this.hass, this._config?.entity, undefined, this._config?.default_client_device) },
                        { value: 'cast', label: localize(lang, 'editor.action_cast') },
                        { value: 'more-info', label: localize(lang, 'editor.action_more_info') },
                        { value: 'trailer', label: localize(lang, 'editor.action_trailer') },
                        { value: 'call-service', label: localize(lang, 'editor.action_call_service') },
                        { value: 'none', label: localize(lang, 'editor.action_none') },
                      ],
                    },
                  }}
                  .value=${clickAction}
                  .label=${localize(lang, 'editor.click_action')}
                  label="${localize(lang, 'editor.click_action')}"
                  @value-changed=${this._clickActionChanged}
                ></ha-selector>
              </div>

              <div class="form-row">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
                    select: {
                      mode: 'dropdown',
                      options: [
                        { value: 'jellyfin', label: serverBrandText(localize(lang, 'editor.action_jellyfin'), this.hass, this._config?.entity, undefined, this._config?.default_client_device) },
                        { value: 'play-browser', label: localize(lang, 'editor.action_play_browser') },
                        { value: 'play-client', label: serverBrandText(localize(lang, 'editor.action_play_client'), this.hass, this._config?.entity, undefined, this._config?.default_client_device) },
                        { value: 'cast', label: localize(lang, 'editor.action_cast') },
                        { value: 'more-info', label: localize(lang, 'editor.action_more_info') },
                        { value: 'trailer', label: localize(lang, 'editor.action_trailer') },
                        { value: 'call-service', label: localize(lang, 'editor.action_call_service') },
                        { value: 'none', label: localize(lang, 'editor.action_none') },
                      ],
                    },
                  }}
                  .value=${holdAction}
                  .label=${localize(lang, 'editor.hold_action')}
                  label="${localize(lang, 'editor.hold_action')}"
                  @value-changed=${this._holdActionChanged}
                ></ha-selector>
              </div>
            </div>

            <div class="side-by-side">
              <div class="form-row ${isCastActive ? 'double-tap-aligned' : ''}">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
                    select: {
                      mode: 'dropdown',
                      options: [
                        { value: 'jellyfin', label: serverBrandText(localize(lang, 'editor.action_jellyfin'), this.hass, this._config?.entity, undefined, this._config?.default_client_device) },
                        { value: 'play-browser', label: localize(lang, 'editor.action_play_browser') },
                        { value: 'play-client', label: serverBrandText(localize(lang, 'editor.action_play_client'), this.hass, this._config?.entity, undefined, this._config?.default_client_device) },
                        { value: 'cast', label: localize(lang, 'editor.action_cast') },
                        { value: 'more-info', label: localize(lang, 'editor.action_more_info') },
                        { value: 'trailer', label: localize(lang, 'editor.action_trailer') },
                        { value: 'call-service', label: localize(lang, 'editor.action_call_service') },
                        { value: 'none', label: localize(lang, 'editor.action_none') },
                      ],
                    },
                  }}
                  .value=${doubleTapAction}
                  .label=${localize(lang, 'editor.double_tap_action')}
                  label="${localize(lang, 'editor.double_tap_action')}"
                  @value-changed=${this._doubleTapActionChanged}
                ></ha-selector>
              </div>

              ${isCastActive
            ? html`
                    <div class="form-row">
                      <ha-entity-picker
                        .hass=${this.hass}
                        .value=${this._config.default_cast_device}
                        .includeDomains=${['media_player']}
                        .entityFilter=${this._filterCastDevices}
                        .label=${localize(lang, 'editor.default_cast_device') || 'Default Cast Device'}
                        label="${localize(lang, 'editor.default_cast_device') || 'Default Cast Device'}"
                        @value-changed=${this._defaultCastDeviceChanged}
                      ></ha-entity-picker>
                    </div>

                    <div class="form-row">
                      <ha-selector
                        .hass=${this.hass}
                        .selector=${{
                          select: {
                            mode: 'dropdown',
                            options: [
                              { value: 'auto', label: serverBrandText(localize(lang, 'editor.subtitles_auto') || 'Auto (Jellyfin User Profile)', this.hass, this._config?.entity, undefined, this._config?.default_client_device) },
                              { value: 'none', label: localize(lang, 'editor.subtitles_none') || 'None (Disabled)' },
                              { value: 'forced_only', label: localize(lang, 'editor.subtitles_forced_only') || 'Forced Only' },
                              { value: 'custom', label: localize(lang, 'editor.subtitles_custom') || 'Custom Language List' },
                            ],
                          },
                        }}
                        .value=${this._config.subtitle_mode || 'auto'}
                        .label=${localize(lang, 'editor.subtitles') || 'Cast Subtitles'}
                        label="${localize(lang, 'editor.subtitles') || 'Cast Subtitles'}"
                        @value-changed=${this._subtitleModeChanged}
                      ></ha-selector>
                    </div>

                    ${(this._config.subtitle_mode === 'custom')
                      ? html`
                        <div class="form-row">
                          <ha-selector
                            .hass=${this.hass}
                            .selector=${{ text: {} }}
                            .value=${this._config.subtitle_language || ''}
                            .label=${localize(lang, 'editor.subtitle_languages') || 'Cast Subtitle Priority (e.g. sl, en)'}
                            label="${localize(lang, 'editor.subtitle_languages') || 'Cast Subtitle Priority (e.g. sl, en)'}"
                            @value-changed=${this._subtitleLanguageChanged}
                          ></ha-selector>
                        </div>
                      `
                      : ''}
                  `
            : html`<div></div>`}
            </div>

            ${isClientActive
            ? html`
                <div class="form-row">
                  <ha-entity-picker
                    .hass=${this.hass}
                    .value=${this._config.default_client_device}
                    .includeDomains=${['media_player']}
                    .entityFilter=${this._filterClientDevices}
                    .label=${serverBrandText(localize(lang, 'editor.default_client_device') || 'Default Jellyfin Client', this.hass, this._config?.entity, undefined, this._config?.default_client_device)}
                    label="${serverBrandText(localize(lang, 'editor.default_client_device') || 'Default Jellyfin Client', this.hass, this._config?.entity, undefined, this._config?.default_client_device)}"
                    @value-changed=${this._defaultClientDeviceChanged}
                  ></ha-entity-picker>
                  ${!this._hasConfiguredClientDevices()
                    ? html`
                        <div class="warning-banner">
                          <ha-icon icon="mdi:alert-circle-outline"></ha-icon>
                          <span>${serverBrandText(localize(lang, 'editor.no_client_devices_warning') || 'No Jellyfin client devices configured in the JellyHA integration. Please configure devices in Settings → Devices & services → JellyHA → Configure.', this.hass, this._config?.entity, undefined, this._config?.default_client_device)}</span>
                        </div>
                      `
                    : ''}
                </div>
              `
            : ''}

            ${clickAction === 'call-service'
            ? html`
                <div class="form-row">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
                      entity: {
                        domain: 'script',
                      },
                    }}
                    .value=${this._config.click_service || this._config.service || ''}
                    .label=${`${localize(lang, 'editor.click_action')}: ${localize(lang, 'editor.service_to_call')}`}
                    label="${localize(lang, 'editor.click_action')}: ${localize(lang, 'editor.service_to_call')}"
                    @value-changed=${this._clickServiceChanged}
                  ></ha-selector>
                </div>
              `
            : ''}

            ${holdAction === 'call-service'
            ? html`
                <div class="form-row">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
                      entity: {
                        domain: 'script',
                      },
                    }}
                    .value=${this._config.hold_service || this._config.service || ''}
                    .label=${`${localize(lang, 'editor.hold_action')}: ${localize(lang, 'editor.service_to_call')}`}
                    label="${localize(lang, 'editor.hold_action')}: ${localize(lang, 'editor.service_to_call')}"
                    @value-changed=${this._holdServiceChanged}
                  ></ha-selector>
                </div>
              `
            : ''}

            ${doubleTapAction === 'call-service'
            ? html`
                <div class="form-row">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
                      entity: {
                        domain: 'script',
                      },
                    }}
                    .value=${this._config.double_tap_service || this._config.service || ''}
                    .label=${`${localize(lang, 'editor.double_tap_action')}: ${localize(lang, 'editor.service_to_call')}`}
                    label="${localize(lang, 'editor.double_tap_action')}: ${localize(lang, 'editor.service_to_call')}"
                    @value-changed=${this._doubleTapServiceChanged}
                  ></ha-selector>
                </div>
              `
            : ''}

            <div class="section-divider"></div>

            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.enable_browser_player !== false}
                @change=${this._enableBrowserPlayerChanged}
              ></ha-switch>
              <span>${localize(lang, 'editor.enable_browser_player')}</span>
            </div>

            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.show_now_playing !== false}
                @change=${this._showNowPlayingChanged}
              ></ha-switch>
              <span>${localize(lang, 'editor.show_now_playing_overlay')}</span>
            </div>

            <div class="checkbox-row" style="margin-top: 12px; margin-bottom: 4px;">
              <ha-switch
                .checked=${this._config.enable_custom_play_actions === true}
                @change=${this._enableCustomPlayActionsChanged}
              ></ha-switch>
              <span>${localize(lang, 'editor.enable_custom_play_actions') || 'Custom Play Actions'}</span>
            </div>
            <div class="helper-text">
              ${localize(lang, 'editor.custom_play_actions_helper') || 'When enabled, play targets in the More Info dialog are controlled by modal_play_actions in YAML. You can add multiple scripts, cast devices, or custom labels. When disabled, standard card settings are used.'}
              <a
                href="https://github.com/zupancicmarko/JellyHA/blob/main/docs/cards.md#custom-play-actions-modal_play_actions"
                target="_blank"
                rel="noopener noreferrer"
              >${localize(lang, 'editor.view_yaml_examples') || 'View YAML examples ↗'}</a>
            </div>
            ${this._config.enable_custom_play_actions && (!this._config.modal_play_actions || this._config.modal_play_actions.length === 0)
              ? html`
                <div class="warning-banner">
                  <ha-icon icon="mdi:alert-outline"></ha-icon>
                  <span>${localize(lang, 'editor.custom_play_actions_none_configured') || 'None of the actions have been selected yet. Configure a Cast device or Script above, or define custom play targets in YAML under modal_play_actions.'}</span>
                </div>
              `
              : ''}
          </div>
        </ha-expansion-panel>
      </div>
    `;
  }

  private _entityChanged(e: CustomEvent): void {
    this._updateConfig('entity', e.detail.value);
  }

  private _showRouletteChanged(e: Event): void {
    this._updateConfig('show_roulette', (e.target as HTMLInputElement).checked);
  }

  private _rouletteStyleChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('roulette_style', value);
    }
  }

  private _titleChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    this._updateConfig('title', value);
  }

  private _layoutChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('layout', value);
    }
  }

  private _columnsChanged(e: CustomEvent): void {
    const raw = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    this._updateConfig('columns', Number(raw));
  }

  private _rowsChanged(e: CustomEvent): void {
    const raw = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    this._updateConfig('rows', Number(raw));
  }

  private _mediaTypeChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('media_type', value);
    }
  }

  private _tvContentChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('tv_content', value);
    }
  }

  private _itemsPerPageChanged(e: CustomEvent): void {
    const raw = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (raw !== '' && raw !== null && raw !== undefined) {
      this._updateConfig('items_per_page', Number(raw));
    } else {
      this._updateConfig('items_per_page', null);
    }
  }

  private _maxPagesChanged(e: CustomEvent): void {
    const raw = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (raw === '' || raw === null || raw === undefined) {
      this._updateConfig('max_pages', null);
    } else {
      this._updateConfig('max_pages', Number(raw));
    }
  }

  private _autoSwipeIntervalChanged(e: CustomEvent): void {
    const raw = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    this._updateConfig('auto_swipe_interval', Number(raw || 0));
  }

  private _newBadgeDaysChanged(e: CustomEvent): void {
    const raw = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (raw === '' || raw === null || raw === undefined) {
      this._updateConfig('new_badge_days', null);
    } else {
      this._updateConfig('new_badge_days', Number(raw));
    }
  }

  private _clickActionChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('click_action', value);
    }
  }

  private _holdActionChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('hold_action', value);
    }
  }

  private _doubleTapActionChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('double_tap_action', value);
    }
  }

  private _clickServiceChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('click_service', value);
    }
  }

  private _holdServiceChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('hold_service', value);
    }
  }

  private _doubleTapServiceChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('double_tap_service', value);
    }
  }

  private _filterCastDevices = (stateObj: any): boolean => {
    const eid = stateObj?.entity_id;
    if (!eid || !eid.startsWith('media_player.')) {
      return false;
    }
    if (eid === this._config?.default_cast_device) {
      return true;
    }
    const platform = (this.hass as any)?.entities?.[eid]?.platform;
    if (platform) {
      return platform === 'cast';
    }
    return !eid.startsWith('media_player.jellyha_');
  };

  private _isConfiguredClientDevice(stateObj: any): boolean {
    const eid = stateObj?.entity_id;
    if (!eid || !eid.startsWith('media_player.')) {
      return false;
    }

    // Must exist as an active entity in hass.states (not restored/unavailable/ghost)
    const liveState = this.hass?.states?.[eid] || stateObj;
    if (!liveState || liveState.state === 'unavailable' || liveState.state === 'unknown') {
      return false;
    }

    // If hass.states is available, the entity must actually be present in the state machine
    if (this.hass?.states && !this.hass.states[eid]) {
      return false;
    }

    const entityEntry = (this.hass as any)?.entities?.[eid];
    if (entityEntry?.disabled_by) {
      return false;
    }

    const friendlyName: string = String(liveState?.attributes?.friendly_name || '');

    // Explicitly exclude Library Browser
    if (
      eid.includes('library_browser') ||
      eid.includes('media_browser') ||
      friendlyName.toLowerCase().includes('library browser')
    ) {
      return false;
    }

    const uniqueId: string = entityEntry?.unique_id || '';

    // Exclude if unique_id indicates media_browser
    if (uniqueId.includes('_media_browser') || uniqueId === 'JellyHA_media_browser') {
      return false;
    }

    // Exclude User media players (unique_id contains _media_player_<guid>, e.g. Moonfin, User admin)
    if (uniqueId.includes('_media_player_') && !uniqueId.includes('_device_player_')) {
      return false;
    }

    // Must be a JellyHA device player
    const isJellyhaPlatform =
      entityEntry?.platform === 'jellyha' ||
      eid.startsWith('media_player.jellyha_') ||
      liveState?.attributes?.device_id !== undefined;

    if (!isJellyhaPlatform) {
      return false;
    }

    // 1. Matches state attribute device_id exposed by JellyHADeviceMediaPlayer
    if (liveState?.attributes?.device_id) {
      return true;
    }

    // 2. Matches configured device player unique_id (entry_id_device_player_<device_id>)
    if (uniqueId.includes('_device_player_')) {
      return true;
    }

    // 3. Name or entity ID conventions for active JellyHA device players
    if (friendlyName.startsWith('Device ') || eid.includes('_device_')) {
      return true;
    }

    return false;
  }

  private _filterClientDevices = (stateObj: any): boolean => {
    return this._isConfiguredClientDevice(stateObj);
  };

  private _hasConfiguredClientDevices(): boolean {
    if (!this.hass?.states) return false;
    return Object.keys(this.hass.states).some(eid =>
      this._isConfiguredClientDevice(this.hass.states[eid])
    );
  };

  private _defaultClientDeviceChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    this._updateConfig('default_client_device', value);
  }

  private _defaultCastDeviceChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    this._updateConfig('default_cast_device', value);
  }

  private _subtitleModeChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('subtitle_mode', value);
    }
  }

  private _subtitleLanguageChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('subtitle_language', value);
    }
  }

  private _showNowPlayingChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_now_playing', target.checked);
  }

  private _enableBrowserPlayerChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    const checked = target.checked;
    const newConfig = { ...this._config, enable_browser_player: checked };

    if (newConfig.enable_custom_play_actions && newConfig.modal_play_actions) {
      if (checked) {
        const hasBrowser = newConfig.modal_play_actions.some(t => t.type === 'browser' || (t.type as any) === 'play-browser');
        if (!hasBrowser) {
          const castIdx = newConfig.modal_play_actions.findIndex(t => t.type === 'cast');
          const insertIdx = castIdx !== -1 ? castIdx + 1 : 0;
          newConfig.modal_play_actions = [
            ...newConfig.modal_play_actions.slice(0, insertIdx),
            {
              type: 'browser',
              name: 'Play in Browser',
              icon: 'mdi:monitor',
            },
            ...newConfig.modal_play_actions.slice(insertIdx),
          ];
        }
      } else {
        newConfig.modal_play_actions = newConfig.modal_play_actions.filter(
          t => t.type !== 'browser' && (t.type as any) !== 'play-browser'
        );
      }
    }

    this._config = newConfig;
    fireEvent(this as unknown as EventTarget, 'config-changed', { config: newConfig });
  }

  private _showTitleChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_title', target.checked);
  }

  private _showYearChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_year', target.checked);
  }

  private _showRatingsChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_ratings', target.checked);
  }

  private _isRuntimeOptionVisible(): boolean {
    const mediaType = this._config?.media_type;
    const tvContent = this._config?.tv_content || 'series';
    return !(mediaType === 'series' && tvContent === 'series');
  }

  private _showRuntimeChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_runtime', target.checked);
  }

  private _showMediaTypeBadgeChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_media_type_badge', target.checked);
  }

  private _showWatchedStatusChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_watched_status', target.checked);
  }

  private _showGenresChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_genres', target.checked);
  }

  private _showDateAddedChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_date_added', target.checked);
  }

  private _showDescriptionOnHoverChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_description_on_hover', target.checked);
  }


  private _showSpotlightChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_spotlight', target.checked);
  }

  private _showCardBackdropChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_card_backdrop', target.checked);
    this._updateConfig('featured_queue_backdrop', target.checked);
  }

  private _horizontalAlignmentChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('horizontal_alignment', value);
    }
  }

  private _enablePaginationChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('enable_pagination', target.checked);
  }

  private _showPaginationDotsChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_pagination_dots', target.checked);
  }

  private _filterFavoritesChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('filter_favorites', target.checked);
  }

  private _statusFilterChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('status_filter', value);
    }
  }

  private _filterNewlyAddedChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('filter_newly_added', target.checked);
  }

  private _showSearchChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('show_search', target.checked);
  }

  private _sortOptionChanged(e: CustomEvent): void {
    const value = e.detail?.value !== undefined ? e.detail.value : (e.target as any)?.value;
    if (value !== undefined) {
      this._updateConfig('sort_option', value);
    }
  }

  private _useSeriesImageChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._updateConfig('use_series_image', target.checked);
  }

  private _enableCustomPlayActionsChanged(e: Event): void {
    const target = e.target as HTMLInputElement;
    const checked = target.checked;

    if (!this._config) return;

    const newConfig = { ...this._config, enable_custom_play_actions: checked };

    if (checked) {
      // If modal_play_actions is not yet set or empty, check if we can prefill from current card settings
      if (!newConfig.modal_play_actions || newConfig.modal_play_actions.length === 0) {
        const prefilled: PlayTarget[] = [];
        if (this._config.default_cast_device) {
          prefilled.push({
            type: 'cast',
            name: 'Cast to Chromecast',
            device: this._config.default_cast_device,
            icon: 'mdi:cast',
          });
        }
        if (this._config.default_client_device) {
          prefilled.push({
            type: 'client',
            name: serverBrandText('Play on Jellyfin Client', this.hass, this._config?.entity, undefined, this._config?.default_client_device),
            device: this._config.default_client_device,
            icon: 'mdi:television-play',
          });
        }
        if (this._config.enable_browser_player !== false) {
          prefilled.push({
            type: 'browser',
            name: 'Play in Browser',
            icon: 'mdi:monitor',
          });
        }
        const script = this._config.modal_service ||
          (this._config.click_action === 'call-service' ? (this._config.click_service || this._config.service) : undefined) ||
          (this._config.hold_action === 'call-service' ? this._config.hold_service : undefined) ||
          (this._config.double_tap_action === 'call-service' ? this._config.double_tap_service : undefined) ||
          this._config.click_service ||
          this._config.service;
        if (script) {
          prefilled.push({
            type: 'script',
            name: getScriptDefaultName(this.hass, script),
            service: script,
            icon: 'mdi:play',
          });
        }
        // Only assign prefilled if targets actually exist on the card!
        // If none are configured, do NOT save a blank array modal_play_actions: []
        if (prefilled.length > 0) {
          newConfig.modal_play_actions = prefilled;
        }
      } else if (this._config.enable_browser_player !== false) {
        // If modal_play_actions already exists, ensure browser target is included if not yet present
        const hasBrowser = newConfig.modal_play_actions.some(t => t.type === 'browser' || (t.type as any) === 'play-browser');
        if (!hasBrowser) {
          const castIdx = newConfig.modal_play_actions.findIndex(t => t.type === 'cast');
          const insertIdx = castIdx !== -1 ? castIdx + 1 : 0;
          newConfig.modal_play_actions = [
            ...newConfig.modal_play_actions.slice(0, insertIdx),
            {
              type: 'browser',
              name: 'Play in Browser',
              icon: 'mdi:monitor',
            },
            ...newConfig.modal_play_actions.slice(insertIdx),
          ];
        }
      }
    }
    // If unchecked, modal_play_actions remains in newConfig untouched so state is preserved.

    this._config = newConfig;
    fireEvent(this as unknown as EventTarget, 'config-changed', { config: newConfig });
  }

  private _updateConfig(key: string, value: unknown): void {
    if (!this._config) {
      return;
    }

    const newConfig = { ...this._config, [key]: value };
    this._config = newConfig;

    fireEvent(this as unknown as EventTarget, 'config-changed', { config: newConfig });
  }
}

declare global {
  interface HTMLElementTagNameMap {
    'jellyha-library-editor': JellyHALibraryEditor;
  }
}

