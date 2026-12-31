/**
 * JellyHA Library Card for Home Assistant
 * 
 * A Lovelace card that displays media from your Jellyfin server
 */

import { LitElement, html, nothing, PropertyValues, TemplateResult } from 'lit';
import { customElement, property, state, query } from 'lit/decorators.js';

import { HomeAssistant, LovelaceCard, MediaItem, SensorData, JellyHALibraryCardConfig, PlayTarget } from '../shared/types';
import { isNewItem, getScriptDefaultName } from '../shared/utils';
import { JellyHAItemDetailsModal } from '../components/jellyha-item-details-modal';
import { showJellyHARouletteModal, resumeJellyHARouletteModal } from '../components/jellyha-roulette-modal';
import { showJellyHABrowserPlayer } from '../components/jellyha-browser-player';
import { cardStyles } from '../styles/jellyha-library-styles';
import { localize } from '../shared/localize';
import { serverBrandText } from '../shared/server-brand';
import { getLibraryWatchedPlayerEntities } from '../shared/power-volume-helpers';
import { safeOpenWindow } from '../shared/safe-url';

// Import modal for side effects (registration)
import '../components/jellyha-item-details-modal';
import '../components/jellyha-roulette-modal';
import '../components/jellyha-browser-player';

// Import editor for side effects
import '../editors/jellyha-library-editor';

// Import media item for side effects
import '../components/jellyha-media-item';

// Register card in the custom cards array
const CARD_VERSION = '1.9.0';

console.info(
  `%c JELLYHA-LIBRARY-CARD %c v${CARD_VERSION} `,
  'color: white; background: #00a4dc; font-weight: bold;',
  'color: #00a4dc; background: white; font-weight: bold;'
);

// Register card for picker
if (typeof window !== 'undefined') {
  window.customCards = window.customCards || [];
  if (!window.customCards.some(card => card.type === 'jellyha-library-card')) {
    window.customCards.push({
      type: 'jellyha-library-card',
      name: 'JellyHA Library',
      description: 'Display media from Jellyfin or Emby',
      preview: true,
    });
  }
}

const DEFAULT_CONFIG: Partial<JellyHALibraryCardConfig> = {
  title: '',
  layout: 'carousel',
  media_type: 'both',
  tv_content: 'series',
  items_per_page: 3,
  max_pages: 5,
  auto_swipe_interval: 0, // 0 = disabled, otherwise seconds
  columns: 2,
  show_title: true,
  show_year: true,
  show_runtime: true,
  show_ratings: true,
  show_media_type_badge: true,
  show_genres: true,
  show_description_on_hover: true,
  enable_pagination: true,
  show_pagination_dots: true,
  horizontal_alignment: 'center',
  show_date_added: false,
  rating_source: 'auto',
  new_badge_days: 3,
  theme: 'auto',
  show_watched_status: true,
  click_action: 'more-info',
  hold_action: 'jellyfin',
  double_tap_action: 'none',
  default_cast_device: '',
  default_client_device: '',
  show_now_playing: true,
  use_series_image: false,
  show_search: false,
  show_roulette: false,
  show_card_backdrop: true,
  featured_queue_backdrop: true,
  show_spotlight: true,
  filter_favorites: false,
  status_filter: 'all',
  filter_newly_added: false,
  sort_option: 'date_added_desc',
};

// Helper function to fire events (replaces custom-card-helpers)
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

@customElement('jellyha-library-card')
export class JellyHALibraryCard extends LitElement {
  @property({ attribute: false }) hass!: HomeAssistant;
  @state() private _config!: JellyHALibraryCardConfig;
  @state() private _currentPage = 0;
  @state() private _itemsPerPage = 5;
  @state() private _pressStartTime: number = 0;
  @state() private _holdTimer?: number;
  @state() private _isHoldActive: boolean = false;
  @state() private _rewindActive: boolean = false;
  @state() private _items: MediaItem[] = [];
  @state() private _error?: string;
  @state() private _lastUpdate: string = '';
  private _rouletteItemsCache: { lastUpdate: string; items: MediaItem[] } | null = null;
  @state() private _mostRecentNextUpItemId?: string;
  @state() private _searchQuery = '';
  @state() private _searchGenre = '';
  @query('jellyha-item-details-modal') private _modal!: JellyHAItemDetailsModal;

  private _touchStartX: number = 0;
  private _touchStartY: number = 0;
  private _isOverscrolling: boolean = false;
  private _elasticAnchorX: number = 0;
  private _itemTouchStartX: number = 0;
  private _itemTouchStartY: number = 0;

  private _resizeObserver?: ResizeObserver;
  private _resizeHandler?: () => void;
  private _containerWidth = 0;
  private readonly LIST_ITEM_MIN_WIDTH = 300; // Minimum width per list column
  private readonly FEATURED_QUEUE_ITEM_MIN_WIDTH = 200; // Minimum card width to show horizontal info in featured layout
  private _autoSwipeTimer?: number;
  @state() private _effectiveListColumns = 1; // Calculated based on container width
  @state() private _isFeaturedCramped = false;

  private _isSwiping = false;
  private _autoSwipePaused = false;
  private _animationFrameId?: number;
  private _lastFrameTime = 0;
  private _scrollAccumulator = 0;

  // Scroll indicator state (for non-paginated scrollable content)
  @state() private _scrollProgress = 0; // 0-1 representing scroll position
  @state() private _hasScrollableContent = false;
  private readonly SCROLL_INDICATOR_DOTS = 5; // Number of dots in scroll indicator

  static styles = cardStyles;

  constructor() {
    super();
    this._onDotClick = this._onDotClick.bind(this);
    this._handleTouchStart = this._handleTouchStart.bind(this);
    this._handleTouchMove = this._handleTouchMove.bind(this);
    this._handleTouchEnd = this._handleTouchEnd.bind(this);
    // Pointer events for Android Companion App
    this._handlePointerDown = this._handlePointerDown.bind(this);
    this._handlePointerMove = this._handlePointerMove.bind(this);
    this._handlePointerUp = this._handlePointerUp.bind(this);
    // Scroll handler for elastic indicator
    this._handleScroll = this._handleScroll.bind(this);
  }

  connectedCallback(): void {
    super.connectedCallback();
    this._setupResizeHandler();
    // Add interaction listeners for auto-swipe
    this.addEventListener('mouseenter', this._handleMouseEnter);
    this.addEventListener('mouseleave', this._handleMouseLeave);
    this.addEventListener('touchstart', this._handleTouchStartInteraction, { passive: true });
    this.addEventListener('touchend', this._handleTouchEndInteraction);
    this._setupAutoSwipe();
    if (typeof window !== 'undefined') {
      window.addEventListener('jellyha-item-deleted', this._handleItemDeleted);
    }
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    this._resizeObserver?.disconnect();
    if (this._resizeHandler) {
      window.removeEventListener('resize', this._resizeHandler);
    }
    this.removeEventListener('mouseenter', this._handleMouseEnter);
    this.removeEventListener('mouseleave', this._handleMouseLeave);
    this.removeEventListener('touchstart', this._handleTouchStartInteraction);
    this.removeEventListener('touchend', this._handleTouchEndInteraction);
    this._clearAutoSwipe();
    if (typeof window !== 'undefined') {
      window.removeEventListener('jellyha-item-deleted', this._handleItemDeleted);
    }
  }

  private _setupAutoSwipe(): void {
    this._clearAutoSwipe();
    const interval = this._config?.auto_swipe_interval;
    if (!interval || interval <= 0) return;

    if (this._config.enable_pagination !== false || this._config.layout === 'featured') {
      // Version 1: Paginated (Interval-based)
      this._autoSwipeTimer = window.setInterval(() => {
        if (!this._autoSwipePaused) {
          this._handleAutoSwipePage();
        }
      }, interval * 1000);
    } else {
      // Version 2: Continuous Scroll (RAF-based)
      this._startContinuousScroll();
    }
  }

  private _clearAutoSwipe(): void {
    if (this._autoSwipeTimer) {
      clearInterval(this._autoSwipeTimer);
      this._autoSwipeTimer = undefined;
    }
    if (this._animationFrameId) {
      cancelAnimationFrame(this._animationFrameId);
      this._animationFrameId = undefined;
    }
  }

  /* Interaction Handlers for Pausing */
  private _handleMouseEnter = (): void => { this._autoSwipePaused = true; };
  private _handleMouseLeave = (): void => { this._autoSwipePaused = false; };
  private _handleTouchStartInteraction = (): void => { this._autoSwipePaused = true; };
  // Resume after a delay on touch end to let momentum settle (if any) or just resume
  private _handleTouchEndInteraction = (): void => {
    setTimeout(() => { this._autoSwipePaused = false; }, 2000);
  };

  /* Continuous Scroll Logic */
  private _startContinuousScroll(): void {
    const scrollFn = (timestamp: number) => {
      if (!this._lastFrameTime) this._lastFrameTime = timestamp;
      const deltaTime = timestamp - this._lastFrameTime;
      this._lastFrameTime = timestamp;

      if (!this._autoSwipePaused && this._config.auto_swipe_interval) {
        const scrollContainer = this.shadowRoot?.querySelector('.carousel, .grid-wrapper, .list-wrapper, .featured-wrapper') as HTMLElement;

        if (scrollContainer) {
          const { scrollLeft, scrollWidth, clientWidth } = scrollContainer;

          // Sync accumulator if it's way off (e.g. user manually scrolled)
          // We allow small drift, but if user drags, we need to re-sync
          // Initialize if 0 (first run) or drift > 10
          if (Math.abs(this._scrollAccumulator - scrollLeft) > 10) {
            this._scrollAccumulator = scrollLeft;
          }

          // Calculate speed: We want to scroll 'clientWidth' pixels in 'interval' seconds
          // pixelsPerMs = clientWidth / (interval * 1000)
          const pxPerMs = clientWidth / (this._config.auto_swipe_interval * 1000);
          const scrollStep = pxPerMs * deltaTime;

          // Infinite Scroll Reset Logic
          // We assume content is duplicated. Loop point is approx half scrollWidth.
          const resetThreshold = scrollWidth / 2;

          this._scrollAccumulator += scrollStep;

          if (this._scrollAccumulator >= resetThreshold) {
            // Seamlessly jump back
            this._scrollAccumulator = this._scrollAccumulator - resetThreshold;
            scrollContainer.scrollLeft = this._scrollAccumulator;
          } else {
            // Normal scroll
            // Use the accumulated value for precise sub-pixel tracking
            scrollContainer.scrollLeft = this._scrollAccumulator;
          }
        }
      }

      this._animationFrameId = requestAnimationFrame(scrollFn);
    };

    this._animationFrameId = requestAnimationFrame(scrollFn);
  }

  /* Helper to get items per page based on layout */
  private _getEffectiveItemsPerPage(): number {
    if (this._config?.layout === 'featured') {
      const sideColumns = Math.max(1, this._config.columns || 1);
      const sideRows = Math.max(2, Math.min(3, this._config.rows || 3));
      return 1 + (sideColumns * sideRows);
    }
    return this._config?.items_per_page || this._itemsPerPage;
  }

  /* Pagination Auto Swipe Logic */
  private async _handleAutoSwipePage(): Promise<void> {
    // Determine if we need to loop
    // Re-calculate basic stats
    const items = this._items || []; // Use cached items
    const itemsPerPage = this._getEffectiveItemsPerPage();
    const maxPages = this._config.max_pages || 10;
    const totalPages = Math.min(Math.ceil(items.length / itemsPerPage), maxPages);

    if (this._currentPage >= totalPages - 1) {
      // Loop back to start
      await this._animatePageChange('next', () => { // Animate direction 'next' usually feels like forward movement even when looping
        this._currentPage = 0;
      });
    } else {
      // Normal next page
      this._nextPage();
    }
  }

  /* Pagination Handlers */
  private async _nextPage(): Promise<void> {
    if (!this._config?.entity || !this.hass) return;
    const entity = this.hass.states[this._config.entity];
    if (!entity) return;

    // Get items directly as per previous implementation logic
    // Use _items fetched from WebSocket
    const items = this._filterItems(this._items || []);

    const itemsPerPage = this._getEffectiveItemsPerPage();
    const maxPages = this._config.max_pages || 10;
    const totalPages = Math.min(Math.ceil(items.length / itemsPerPage), maxPages);

    if (this._currentPage < totalPages - 1) {
      await this._animatePageChange('next', () => {
        this._currentPage++;
      });
    }
  }

  private async _prevPage(): Promise<void> {
    if (this._currentPage > 0) {
      await this._animatePageChange('prev', () => {
        this._currentPage--;
      });
    }
  }

  /**
   * Helper to set scroll position after page change
   */
  private _setScrollPosition(position: 'start' | 'end'): void {
    const scrollContainer = this.shadowRoot?.querySelector('.carousel, .grid-wrapper, .list-wrapper, .featured-wrapper');
    if (scrollContainer) {
      if (position === 'start') {
        scrollContainer.scrollLeft = 0;
      } else {
        // Set to max scroll width to jump to end
        scrollContainer.scrollLeft = scrollContainer.scrollWidth;
      }
    }
  }

  /**
   * Helper to animate page changes (Slide & Fade)
   **/
  private async _animatePageChange(direction: 'next' | 'prev', updateState: () => void): Promise<void> {
    const scrollContainer = this.shadowRoot?.querySelector('.carousel, .grid-wrapper, .list-wrapper, .featured-wrapper') as HTMLElement;
    if (!scrollContainer) {
      updateState();
      return;
    }

    // Phase 1: Exit
    const exitTranslate = direction === 'next' ? '-30px' : '30px';
    scrollContainer.style.transition = 'transform 0.2s ease-out, opacity 0.2s ease-out';
    scrollContainer.style.transform = `translateX(${exitTranslate})`;
    scrollContainer.style.opacity = '0';

    // Wait for exit animation
    await new Promise(resolve => setTimeout(resolve, 200));

    // Phase 2: Update State & Reset properties
    updateState();
    await this.updateComplete;

    // Reset scroll position based on direction
    this._setScrollPosition(direction === 'next' ? 'start' : 'end');

    // Phase 3: Prepare Enter
    const enterTranslate = direction === 'next' ? '30px' : '-30px';
    scrollContainer.style.transition = 'none';
    scrollContainer.style.opacity = '0';
    scrollContainer.style.transform = `translateX(${enterTranslate})`;

    // Force reflow using getComputedStyle (batched read, safer)
    void scrollContainer.offsetHeight;

    // Phase 4: Enter Animation
    scrollContainer.style.transition = 'transform 0.25s ease-out, opacity 0.25s ease-out';
    scrollContainer.style.transform = 'translateX(0)';
    scrollContainer.style.opacity = '1';

    // Cleanup after animation
    await new Promise(resolve => setTimeout(resolve, 250));
    scrollContainer.style.transition = '';
    scrollContainer.style.transform = '';
    scrollContainer.style.opacity = '';
  }

  /**
   * Helper to get total pages (used for elastic check)
   */
  private _getTotalPages(): number {
    if (!this._config?.entity || !this.hass) return 1;
    const entity = this.hass.states[this._config.entity];
    if (!entity) return 1;

    // Quick estimation logic as per _nextPage
    // Use _items fetched from WebSocket
    const items = this._filterItems(this._items || []);
    const itemsPerPage = this._getEffectiveItemsPerPage();
    const maxPages = this._config.max_pages || 10;
    return Math.min(Math.ceil(items.length / itemsPerPage), maxPages);
  }

  // Touch/Swipe handlers
  private _handleTouchStart(e: TouchEvent): void {
    this._touchStartX = e.touches[0].clientX;
    this._touchStartY = e.touches[0].clientY;
    this._isSwiping = false;
    this._isOverscrolling = false;
    this._elasticAnchorX = 0;
  }

  private _handleTouchMove(e: TouchEvent): void {
    if (!this._touchStartX) return;
    const diffX = e.touches[0].clientX - this._touchStartX;
    const diffY = e.touches[0].clientY - this._touchStartY;

    // Only swipe/scroll logic if horizontal movement > vertical
    if (Math.abs(diffX) > Math.abs(diffY)) {
      // Elastic Scroll Effect Logic
      const scrollContainer = this.shadowRoot?.querySelector('.carousel, .grid-wrapper, .list-wrapper, .featured-wrapper') as HTMLElement;
      if (scrollContainer && Math.abs(diffX) > 0) {
        const { scrollLeft, scrollWidth, clientWidth } = scrollContainer;
        const maxScroll = scrollWidth - clientWidth;
        const isStart = scrollLeft <= 5;
        const isEnd = scrollLeft >= maxScroll - 5;
        const showPagination = this._config.show_pagination !== false;

        let shouldElastic = false;

        if (showPagination) {
          // If paginated: only elastic on FIRST page (left pull) or LAST page (right pull)
          const totalPages = this._getTotalPages();
          if (isStart && diffX > 0 && this._currentPage === 0) shouldElastic = true;
          if (isEnd && diffX < 0 && this._currentPage >= totalPages - 1) shouldElastic = true;
        } else {
          // If not paginated: elastic on both ends
          if (isStart && diffX > 0) shouldElastic = true;
          if (isEnd && diffX < 0) shouldElastic = true;
        }

        if (shouldElastic) {
          if (!this._isOverscrolling) {
            // First frame of overscroll - anchor here
            this._isOverscrolling = true;
            this._elasticAnchorX = diffX;
          }

          if (e.cancelable) e.preventDefault(); // Stop native scroll to control transform manually
          // Apply resistance (0.3 factor) to the delta from anchor
          const resistance = 0.3;
          const elasticDiff = diffX - this._elasticAnchorX;

          scrollContainer.style.transition = 'none'; // Follow finger exactly
          scrollContainer.style.transform = `translateX(${elasticDiff * resistance}px)`;
          return;
        }
      }

      if (Math.abs(diffX) > 30) {
        this._isSwiping = true;
        // Allow native scroll to happen otherwise
      }
    }
  }

  private _handleTouchEnd(e: TouchEvent): void {
    // Handle Elastic Reset
    if (this._isOverscrolling) {
      const scrollContainer = this.shadowRoot?.querySelector('.carousel, .grid-wrapper, .list-wrapper, .featured-wrapper') as HTMLElement;
      if (scrollContainer) {
        scrollContainer.style.transition = 'transform 0.4s cubic-bezier(0.25, 0.8, 0.5, 1)';
        scrollContainer.style.transform = '';
      }
      this._isOverscrolling = false;
      this._elasticAnchorX = 0;
      this._touchStartX = 0;
      this._isSwiping = false;
      return; // Stop here, do not trigger page switch
    }

    if (!this._isSwiping) {
      this._touchStartX = 0;
      return;
    }

    // If pagination is disabled, don't switch pages
    if (this._config.show_pagination === false) {
      this._touchStartX = 0;
      this._isSwiping = false;
      return;
    }

    const diffX = e.changedTouches[0].clientX - this._touchStartX;
    const threshold = 50; // Minimum swipe distance
    // Check for either carousel or grid wrapper (whichever is active)
    const scrollContainer = this.shadowRoot?.querySelector('.carousel, .grid-wrapper, .list-wrapper, .featured-wrapper');

    if (diffX < -threshold) {
      // Swipe Left (Next Page)
      // Only switch if we are at the end of scroll
      if (scrollContainer) {
        const { scrollLeft, scrollWidth, clientWidth } = scrollContainer;
        if (scrollLeft + clientWidth >= scrollWidth - 10) {
          this._nextPage();
        }
      } else {
        this._nextPage();
      }
    } else if (diffX > threshold) {
      // Swipe Right (Prev Page)
      // Only switch if we are at the start of scroll
      if (scrollContainer) {
        if (scrollContainer.scrollLeft <= 10) {
          this._prevPage();
        }
      } else {
        this._prevPage();
      }
    }

    this._touchStartX = 0;
    this._isSwiping = false;
  }

  // Pointer events for Android Companion App (uses same logic as touch)
  // Pointer events for Android Companion App (uses same logic as touch)
  private _handlePointerDown(e: PointerEvent): void {
    if (e.pointerType === 'mouse') return; // Skip mouse, only handle touch/pen
    this._touchStartX = e.clientX;
    this._touchStartY = e.clientY;
    this._isSwiping = false;
    this._isOverscrolling = false;
    this._elasticAnchorX = 0;
    // Capture pointer for better tracking on Android
    (e.target as HTMLElement).setPointerCapture?.(e.pointerId);
  }

  private _handlePointerMove(e: PointerEvent): void {
    if (e.pointerType === 'mouse' || !this._touchStartX) return;
    const diffX = e.clientX - this._touchStartX;
    const diffY = e.clientY - this._touchStartY;

    // Only swipe/scroll logic if horizontal movement > vertical
    if (Math.abs(diffX) > Math.abs(diffY)) {
      // Elastic Scroll Effect Logic
      const scrollContainer = this.shadowRoot?.querySelector('.carousel, .grid-wrapper, .list-wrapper, .featured-wrapper') as HTMLElement;
      if (scrollContainer && Math.abs(diffX) > 0) {
        const { scrollLeft, scrollWidth, clientWidth } = scrollContainer;
        const maxScroll = scrollWidth - clientWidth;
        const isStart = scrollLeft <= 5;
        const isEnd = scrollLeft >= maxScroll - 5;
        const showPagination = this._config.show_pagination !== false;

        let shouldElastic = false;

        if (showPagination) {
          const totalPages = this._getTotalPages();
          if (isStart && diffX > 0 && this._currentPage === 0) shouldElastic = true;
          if (isEnd && diffX < 0 && this._currentPage >= totalPages - 1) shouldElastic = true;
        } else {
          if (isStart && diffX > 0) shouldElastic = true;
          if (isEnd && diffX < 0) shouldElastic = true;
        }

        if (shouldElastic) {
          if (!this._isOverscrolling) {
            this._isOverscrolling = true;
            this._elasticAnchorX = diffX;
          }

          if (e.cancelable) e.preventDefault();
          const resistance = 0.3;
          const elasticDiff = diffX - this._elasticAnchorX;

          scrollContainer.style.transition = 'none';
          scrollContainer.style.transform = `translateX(${elasticDiff * resistance}px)`;
          return;
        }
      }

      if (Math.abs(diffX) > 30) {
        this._isSwiping = true;
      }
    }
  }

  private _handlePointerUp(e: PointerEvent): void {
    // Release pointer capture
    (e.target as HTMLElement).releasePointerCapture?.(e.pointerId);

    // Handle Elastic Reset
    if (this._isOverscrolling) {
      const scrollContainer = this.shadowRoot?.querySelector('.carousel, .grid-wrapper, .list-wrapper, .featured-wrapper') as HTMLElement;
      if (scrollContainer) {
        scrollContainer.style.transition = 'transform 0.4s cubic-bezier(0.25, 0.8, 0.5, 1)';
        scrollContainer.style.transform = '';
      }
      this._isOverscrolling = false;
      this._elasticAnchorX = 0;
      this._touchStartX = 0;
      this._isSwiping = false;
      return;
    }

    if (e.pointerType === 'mouse' || !this._isSwiping) {
      this._touchStartX = 0;
      return;
    }

    // If pagination is disabled, don't switch pages
    if (this._config.show_pagination === false) {
      this._touchStartX = 0;
      this._isSwiping = false;
      return;
    }

    const diffX = e.clientX - this._touchStartX;
    const threshold = 50;
    const scrollContainer = this.shadowRoot?.querySelector('.carousel, .grid-wrapper, .list-wrapper, .featured-wrapper');

    if (diffX < -threshold) {
      if (scrollContainer) {
        const { scrollLeft, scrollWidth, clientWidth } = scrollContainer;
        if (scrollLeft + clientWidth >= scrollWidth - 10) {
          this._nextPage();
        }
      } else {
        this._nextPage();
      }
    } else if (diffX > threshold) {
      if (scrollContainer) {
        if (scrollContainer.scrollLeft <= 10) {
          this._prevPage();
        }
      } else {
        this._prevPage();
      }
    }
    this._touchStartX = 0;
    this._isSwiping = false;
  }

  // Scroll handler for elastic dot indicator
  private _handleScroll(e: Event): void {
    const target = e.target as HTMLElement;
    const scrollWidth = target.scrollWidth;
    const clientWidth = target.clientWidth;
    const scrollLeft = target.scrollLeft;

    // Check if content is scrollable
    const isScrollable = scrollWidth > clientWidth + 10; // 10px buffer
    if (isScrollable !== this._hasScrollableContent) {
      this._hasScrollableContent = isScrollable;
    }

    // Calculate scroll progress (0 to 1)
    if (isScrollable) {
      let progress = 0;
      // Check if we are in infinite scroll mode (pagination disabled + auto swipe enabled)
      const isInfiniteScroll = this._config.enable_pagination === false && (this._config.auto_swipe_interval || 0) > 0;

      if (isInfiniteScroll) {
        // In infinite scroll, content is duplicated, so the full loop is half the scroll width
        const loopThreshold = scrollWidth / 2;
        progress = scrollLeft / loopThreshold;
      } else {
        const maxScroll = scrollWidth - clientWidth;
        progress = scrollLeft / maxScroll;
      }

      // Round to 1 when close to end (within 10px or 2%)
      // For infinite scroll, we just clamp, as it will reset automatically
      if (!isInfiniteScroll && (scrollWidth - clientWidth - scrollLeft < 10 || progress > 0.98)) {
        progress = 1;
      }
      // Round to 0 when at start
      if (scrollLeft < 10 || progress < 0.02) {
        progress = 0;
      }
      progress = Math.min(1, Math.max(0, progress));
      // Always update - no threshold, ensures smooth tracking
      this._scrollProgress = progress;
    }
  }

  // Render scroll indicator for non-paginated scrollable content
  private _renderScrollIndicator(): TemplateResult {
    if (!this._hasScrollableContent || this._config.show_pagination_dots === false) return html``;

    const numDots = this.SCROLL_INDICATOR_DOTS;
    const progress = this._scrollProgress;

    // Use round for immediate snapping to nearest dot (consistent in both directions)
    const activeIndex = Math.round(progress * (numDots - 1));

    return html`
      <div class="scroll-indicator">
        ${Array.from({ length: numDots }, (_, i) => {
      const isActive = i === activeIndex;
      // Pill shape at start (first dot when at 0) or end (last dot when at 1)
      const isPill = (i === 0 && progress < 0.1) || (i === numDots - 1 && progress > 0.9);

      return html`
        <span 
          class="scroll-dot ${isActive ? 'active' : ''} ${isPill ? 'pill' : ''}"
        ></span>
      `;
    })}
      </div>
    `;
  }



  private _setupResizeHandler(): void {
    // Create resize handler function
    this._resizeHandler = () => {
      const rect = this.getBoundingClientRect();
      const width = rect.width;

      // If width is 0 (hidden), don't update layout yet
      if (width === 0) return;

      const contentWidth = Math.max(0, width - 32); // Subtract padding

      if (contentWidth !== this._containerWidth) {
        this._containerWidth = contentWidth;
        // Logic for items per page based on ITEM_WIDTH constant (e.g. 150px)
        const ITEM_WIDTH = 160;
        const newItemsPerPage = Math.max(2, Math.floor(contentWidth / ITEM_WIDTH));

        if (newItemsPerPage !== this._itemsPerPage) {
          this._itemsPerPage = newItemsPerPage;
          // Only reset page if drastic change? Or just ensure valid page
          // this._currentPage = 0; // Don't reset page on resize, annoying
          this.requestUpdate();
        }

        // Calculate effective list columns
        this._updateEffectiveListColumns(contentWidth);

        // Calculate cramped mode for featured layout queue cards
        if (this._config && this._config.layout === 'featured') {
          const sideColumns = Math.max(1, this._config.columns || 1);
          let cardWidth: number;
          const sideElem = this.shadowRoot?.querySelector('.featured-side') as HTMLElement;
          if (sideElem && sideElem.clientWidth > 0) {
            cardWidth = (sideElem.clientWidth - (sideColumns - 1) * 10) / sideColumns;
          } else {
            const isStacked = contentWidth < 500;
            const sideWidth = isStacked ? contentWidth : Math.max(0, contentWidth - 266);
            cardWidth = (sideWidth - (sideColumns - 1) * 10) / sideColumns;
          }
          const isCramped = sideColumns >= 3 || cardWidth < this.FEATURED_QUEUE_ITEM_MIN_WIDTH;
          if (isCramped !== this._isFeaturedCramped) {
            this._isFeaturedCramped = isCramped;
            this.requestUpdate();
          }
        }
      }
    };

    // Use ResizeObserver for robust detection
    try {
      this._resizeObserver = new ResizeObserver(() => {
        // Debounce slightly if needed, or just call handler
        if (this._resizeHandler) {
          window.requestAnimationFrame(() => this._resizeHandler!());
        }
      });
      this._resizeObserver.observe(this);
    } catch (e) {
      // Fallback for very old browsers (unlikely in HA)
      console.warn('ResizeObserver not supported, falling back to window resize', e);
    }

    // Always listen to window resize as safety net
    window.addEventListener('resize', this._resizeHandler);

    // Call once initially
    this._resizeHandler();
  }

  private _updateEffectiveListColumns(contentWidth: number): void {
    if (!this._config) return;
    const configColumns = this._config.columns || 1;
    if (configColumns > 1) {
      const maxFitColumns = Math.max(1, Math.floor(contentWidth / this.LIST_ITEM_MIN_WIDTH));
      const newEffectiveColumns = Math.min(configColumns, maxFitColumns);
      if (newEffectiveColumns !== this._effectiveListColumns) {
        this._effectiveListColumns = newEffectiveColumns;
        this.requestUpdate();
      }
    } else if (this._effectiveListColumns !== 1) {
      this._effectiveListColumns = 1;
      this.requestUpdate();
    }
  }

  private _handleDotClick(page: number): void {
    if (page !== this._currentPage) {
      this._currentPage = page;
      this.requestUpdate();
    }
  }

  private _onDotClick(e: Event): void {
    e.stopPropagation();
    e.preventDefault();
    const target = e.currentTarget as HTMLButtonElement;
    const page = parseInt(target.dataset.page || '0', 10);
    this._handleDotClick(page);
  }

  /**
   * Set card configuration
   */
  public setConfig(config: JellyHALibraryCardConfig): void {
    if (!config.entity) {
      throw new Error('Please define an entity');
    }

    this._config = { ...DEFAULT_CONFIG, ...config };
    // Initialize or recalculate effective list columns from config
    if (this._containerWidth > 0) {
      this._updateEffectiveListColumns(this._containerWidth);
    } else {
      this._effectiveListColumns = this._config.columns || 1;
    }
  }

  /**
   * Return the card editor element
   */
  public static getConfigElement(): HTMLElement {
    return document.createElement('jellyha-library-editor');
  }

  /**
   * Return default stub config for card picker
   */
  public static getStubConfig(): Partial<JellyHALibraryCardConfig> {
    return {
      entity: 'sensor.jellyha_library',
      ...DEFAULT_CONFIG,
    };
  }

  /**
   * Get card size for layout
   */
  public getCardSize(): number {
    return this._config?.layout === 'list' || this._config?.layout === 'featured' ? 5 : 3;
  }

  public getLayoutOptions() {
    return {
      grid_rows: 6,
      grid_columns: 12,
    };
  }

  public getGridOptions() {
    return {
      columns: 12,
      rows: 6,
      min_columns: 12,
      min_rows: 4,
    };
  }

  /**
   * Determine if component should update
   */
  protected shouldUpdate(changedProps: PropertyValues): boolean {
    if (!this._config) {
      return false;
    }

    // Always update if internal carousel state changes or items change
    if (changedProps.has('_currentPage') || changedProps.has('_itemsPerPage') || changedProps.has('_items') || changedProps.has('_error') || changedProps.has('_searchQuery') || changedProps.has('_searchGenre') || changedProps.has('_isFeaturedCramped')) {
      return true;
    }

    // Update if scroll indicator state changes
    if (changedProps.has('_scrollProgress') || changedProps.has('_hasScrollableContent')) {
      return true;
    }

    if (changedProps.has('hass')) {
      const oldHass = changedProps.get('hass') as HomeAssistant | undefined;
      if (oldHass) {
        const oldState = oldHass.states[this._config.entity];
        const newState = this.hass.states[this._config.entity];

        // Also check candidate watched media players (cast device, client device, active JellyHA players)
        const watchedPlayers = new Set<string>([
          ...getLibraryWatchedPlayerEntities(this.hass, this._config),
          ...getLibraryWatchedPlayerEntities(oldHass, this._config),
        ]);
        for (const playerId of watchedPlayers) {
          if (oldHass.states[playerId] !== this.hass.states[playerId]) {
            return true;
          }
        }

        return oldState !== newState;
      }
    }

    return changedProps.has('_config');
  }

  /**
   * Fetch items from WebSocket
   */
  private async _fetchItems(): Promise<void> {
    if (!this._config || !this.hass) return;

    const entityState = this.hass.states[this._config.entity];
    if (!entityState) return;

    this._error = undefined; // Reset error


    try {
      let result;
      if (this._config.media_type === 'next_up') {
        result = await this.hass.callWS<{ items: MediaItem[] }>({
          type: 'jellyha/get_user_next_up',
          entity_id: this._config.entity,
          server_entity_id: this._config.entity,
        });
      } else if (
        (this._config.media_type === 'series' || this._config.media_type === 'both' || !this._config.media_type) &&
        this._config.tv_content === 'episodes'
      ) {
        const itemTypes = this._config.media_type === 'series' ? ['Episode'] : ['Movie', 'Episode'];
        result = await this.hass.callWS<{ items: MediaItem[] }>({
          type: 'jellyha/get_latest_items',
          entity_id: this._config.entity,
          server_entity_id: this._config.entity,
          item_types: itemTypes,
        });
      } else {
        result = await this.hass.callWS<{ items: MediaItem[] }>({
          type: 'jellyha/get_items',
          entity_id: this._config.entity,
          server_entity_id: this._config.entity,
        });
      }

      if (result && result.items) {
        this._items = result.items;
        // For Next Up media type, the default API sort is DatePlayed Descending.
        // So the first item in the raw list is the most recently watched series' next episode.
        // We capture this ID to consistently highlight it regardless of frontend sorting.
        if (this._config.media_type === 'next_up' && this._items.length > 0) {
          this._mostRecentNextUpItemId = this._items[0].id;
        } else {
          this._mostRecentNextUpItemId = undefined;
        }
      } else {
        // Fallback or empty
        this._items = [];
        this._mostRecentNextUpItemId = undefined;
      }
    } catch (err) {
      console.error('Error fetching JellyHA items:', err);
      // For Next Up, if WS fails (e.g. old backend), we might just show error or empty
      this._error = `Error fetching items: ${err}`;
    }
  }

  /**
   * Called after update - check for scrollable content and fetch data
   */
  protected updated(changedProps: PropertyValues): void {
    super.updated(changedProps);

    // Check if we need to fetch items
    if (changedProps.has('hass') || changedProps.has('_config')) {
      const entity = this.hass?.states[this._config?.entity];
      if (entity) {
        const entryId = (entity.attributes as unknown as SensorData).entry_id;
        const lastUpdated = (entity.attributes as unknown as SensorData).last_updated;

        let shouldFetch = false;
        if (lastUpdated !== this._lastUpdate || (this._items.length === 0 && entryId)) {
          this._lastUpdate = lastUpdated;
          shouldFetch = true;
        } else if (changedProps.has('_config')) {
          const oldConfig = changedProps.get('_config') as JellyHALibraryCardConfig | undefined;
          if (
            oldConfig &&
            (oldConfig.media_type !== this._config?.media_type ||
              oldConfig.tv_content !== this._config?.tv_content ||
              oldConfig.entity !== this._config?.entity)
          ) {
            shouldFetch = true;
          }
        }

        if (shouldFetch) {
          this._fetchItems();
        }
      }

      if (this._config?.layout === 'featured') {
        const sideColumns = Math.max(1, this._config.columns || 1);
        const sideElem = this.shadowRoot?.querySelector('.featured-side') as HTMLElement;
        if (sideElem && sideElem.clientWidth > 0) {
          const cardWidth = (sideElem.clientWidth - (sideColumns - 1) * 10) / sideColumns;
          this._isFeaturedCramped = sideColumns >= 3 || cardWidth < this.FEATURED_QUEUE_ITEM_MIN_WIDTH;
        } else {
          this._isFeaturedCramped = sideColumns >= 3;
        }
      }
    }

    // Check if carousel/grid/list is scrollable after render
    if (!this._config.enable_pagination) {

      requestAnimationFrame(() => {
        const scrollable = this.shadowRoot?.querySelector('.carousel.scrollable, .grid-wrapper, .list-wrapper') as HTMLElement;
        if (scrollable) {
          const isScrollable = scrollable.scrollWidth > scrollable.clientWidth + 10;
          if (isScrollable !== this._hasScrollableContent) {
            this._hasScrollableContent = isScrollable;
          }
        }
      });
    }
  }

  /**
   * Render the card
   */
  protected render(): TemplateResult {
    if (!this._config || !this.hass) {
      return html``;
    }

    const entity = this.hass.states[this._config.entity];

    if (!entity) {
      return this._renderError(`Entity not found: ${this._config.entity}`);
    }

    if (this._error) {
      return this._renderError(this._error);
    }


    const items = this._filterItems(this._items || []);
    const roulettePlacement = this._getRouletteButtonPlacement();

    return html`
      <ha-card>
        ${this._config.show_spotlight !== false
          ? html`<div class="card-spotlight" aria-hidden="true"></div>`
          : nothing}
        <div class="card-inner">
            ${this._config.title
        ? html`
                  <div class="card-header">
                    <h2>${this._config.title}</h2>
                    ${roulettePlacement === 'header' ? this._renderRouletteTriggerButton() : nothing}
                  </div>
                `
        : nothing}
            ${this._config.show_search ? this._renderSearchBar(items, roulettePlacement === 'search') : nothing}
            <div class="card-content">
              ${items.length === 0
        ? this._renderEmpty()
        : this._renderLayout(items)}
            </div>
        </div>
        ${roulettePlacement === 'floating' ? this._renderRouletteFloatingButton() : nothing}
        <jellyha-item-details-modal .hass=${this.hass}></jellyha-item-details-modal>
      </ha-card>
    `;
  }

  /**
   * Filter items based on config
   */
  private _filterItems(items: MediaItem[]): MediaItem[] {
    let filtered = items;

    // Filter by search query
    if (this._searchQuery) {
      const q = this._searchQuery.toLowerCase();
      filtered = filtered.filter((item) => item.name.toLowerCase().includes(q));
    }

    // Filter by genre
    if (this._searchGenre) {
      filtered = filtered.filter((item) => item.genres && item.genres.includes(this._searchGenre));
    }

    // Filter by media type
    if (this._config.media_type === 'movies') {
      filtered = filtered.filter((item) => item.type === 'Movie');
    } else if (this._config.media_type === 'series') {
      if (this._config.tv_content === 'episodes') {
        filtered = filtered.filter((item) => item.type === 'Episode');
      } else {
        filtered = filtered.filter((item) => item.type === 'Series');
      }
    } else if (this._config.media_type === 'both' || !this._config.media_type) {
      if (this._config.tv_content === 'episodes') {
        filtered = filtered.filter((item) => item.type === 'Movie' || item.type === 'Episode');
      } else {
        filtered = filtered.filter((item) => item.type !== 'Episode');
      }
    } else if (this._config.media_type === 'next_up') {
      // Next Up items are already filtered by backend
    }

    // Filter by favorites
    if (this._config.filter_favorites) {
      filtered = filtered.filter((item) => item.is_favorite === true);
    }

    // Filter by watch status
    const statusFilter = this._config.status_filter || 'all';
    if (statusFilter === 'unwatched') {
      filtered = filtered.filter((item) => !item.is_played);
    } else if (statusFilter === 'watched') {
      filtered = filtered.filter((item) => item.is_played === true);
    }

    // Filter by newly added
    if (this._config.filter_newly_added) {
      filtered = filtered.filter((item) => isNewItem(item, this._config.new_badge_days || 0));
    }

    // CRITICAL: For Next Up, we MUST respect the server's order (which is by Last Played).
    // If we let the card re-sort by default (Date Added), it scrambles the order.
    // So we bypass the client-side sorting block below.
    if (this._config.media_type === 'next_up') {
      const maxPages = this._config.max_pages;
      if (maxPages !== undefined && maxPages !== null && maxPages > 0) {
        const limit = this._getEffectiveItemsPerPage() * maxPages;
        filtered = filtered.slice(0, limit);
      }
      return filtered;
    }

    // Sorting
    const sortOption = this._config.sort_option || 'date_added_desc';
    filtered.sort((a, b) => {
      switch (sortOption) {
        case 'date_added_asc':
          return (a.date_added || '').localeCompare(b.date_added || '');
        case 'date_added_desc':
          return (b.date_added || '').localeCompare(a.date_added || '');

        case 'title_asc':
          return (a.name || '').localeCompare(b.name || '');
        case 'title_desc':
          return (b.name || '').localeCompare(a.name || '');

        case 'year_asc':
          return (a.year || 0) - (b.year || 0);
        case 'year_desc':
          return (b.year || 0) - (a.year || 0);

        case 'last_played_asc':
          return (a.last_played_date || '').localeCompare(b.last_played_date || '');
        case 'last_played_desc':
          return (b.last_played_date || '').localeCompare(a.last_played_date || '');

        default:
          return 0;
      }
    });

    // Apply limit based on items_per_page * max_pages
    const maxPages = this._config.max_pages;
    if (maxPages !== undefined && maxPages !== null && maxPages > 0) {
      const limit = this._getEffectiveItemsPerPage() * maxPages;
      filtered = filtered.slice(0, limit);
    }

    return filtered;
  }

  /**
   * Render media item action handler
   */
  private _handleItemAction(e: CustomEvent): void {
    const { type, item } = e.detail;
    this._performAction(item, type);
  }

  /**
   * Render layout based on config
   */
  private _renderLayout(items: MediaItem[]): TemplateResult {
    const layout = this._config.layout || 'carousel';
    const enablePagination = this._config.enable_pagination !== false;

    if (layout === 'carousel') {
      return this._renderCarousel(items, enablePagination);
    }

    if (layout === 'list') {
      return this._renderList(items, enablePagination);
    }

    if (layout === 'grid') {
      return this._renderGrid(items, enablePagination);
    }

    if (layout === 'featured') {
      return this._renderFeatured(items, enablePagination);
    }

    return html`
      <div class="${layout}">
        ${items.map((item) => html`
            <jellyha-media-item
                .hass=${this.hass}
                .config=${this._config}
                .item=${item}
                .layout=${'grid'}
                @jellyha-action=${this._handleItemAction}
            ></jellyha-media-item>
        `)}
      </div>
    `;
  }

  /**
   * Render carousel with optional pagination
   */
  private _renderCarousel(items: MediaItem[], showPagination: boolean): TemplateResult {
    const itemsPerPage = this._config.items_per_page || this._itemsPerPage;
    const rawMaxPages = this._config.max_pages;
    const maxPagesNum = rawMaxPages ? Number(rawMaxPages) : 0;
    const effectiveMaxPages = (maxPagesNum > 0) ? maxPagesNum : Infinity;
    const hasTile = this._useRouletteTile();
    const totalCount = hasTile ? items.length + 1 : items.length;
    const totalPages = Math.min(Math.ceil(totalCount / itemsPerPage), effectiveMaxPages);

    // Reserve 1 slot on page 0 for the Roulette tile so total items per page stays exact
    const shouldDuplicate = !showPagination && (this._config.auto_swipe_interval || 0) > 0;
    let visibleItems: MediaItem[];
    if (showPagination) {
      if (hasTile) {
        if (this._currentPage === 0) {
          visibleItems = items.slice(0, Math.max(0, itemsPerPage - 1));
        } else {
          const offset = this._currentPage * itemsPerPage - 1;
          visibleItems = items.slice(offset, offset + itemsPerPage);
        }
      } else {
        const startIdx = this._currentPage * itemsPerPage;
        visibleItems = items.slice(startIdx, startIdx + itemsPerPage);
      }
    } else {
      visibleItems = shouldDuplicate ? [...items, ...items] : items;
    }

    return html`
      <div 
        class="carousel-wrapper ${this._config.horizontal_alignment !== 'left' ? 'align-center' : ''}"
        @touchstart="${this._handleTouchStart}"
        @touchmove="${this._handleTouchMove}"
        @touchend="${this._handleTouchEnd}"
        @pointerdown="${this._handlePointerDown}"
        @pointermove="${this._handlePointerMove}"
        @pointerup="${this._handlePointerUp}"
      >
        <div 
          class="carousel ${showPagination ? 'paginated' : 'scrollable'}"
          @scroll="${!showPagination ? this._handleScroll : nothing}"
        >
          ${this._useRouletteTile() && (!showPagination || this._currentPage === 0)
            ? this._renderRouletteTile()
            : nothing}
          ${visibleItems.map((item) => html`
            <jellyha-media-item
                .hass=${this.hass}
                .config=${this._config}
                .item=${item}
                .layout=${'grid'}
                .isNextUpHighlight=${this._config.media_type === 'next_up' && item.id === this._mostRecentNextUpItemId}
                @jellyha-action=${this._handleItemAction}
            ></jellyha-media-item>
          `)}
        </div>
        ${showPagination && totalPages > 1
        ? this._renderPagination(totalPages)
        : nothing}
        ${!showPagination ? this._renderScrollIndicator() : nothing}
      </div>
    `;
  }

  /**
   * Render list with optional pagination
   */
  private _renderList(items: MediaItem[], enablePagination: boolean): TemplateResult {
    const itemsPerPage = this._config.items_per_page || this._itemsPerPage;
    const rawMaxPages = this._config.max_pages;
    const maxPagesNum = rawMaxPages ? Number(rawMaxPages) : 0;
    const effectiveMaxPages = (maxPagesNum > 0) ? maxPagesNum : Infinity;
    const hasTile = this._useRouletteTile();
    const totalCount = hasTile ? items.length + 1 : items.length;
    const totalPages = Math.min(Math.ceil(totalCount / itemsPerPage), effectiveMaxPages);

    // Reserve 1 slot on page 0 for the Roulette tile so the grid never spills an extra orphan row
    const shouldDuplicate = !enablePagination && (this._config.auto_swipe_interval || 0) > 0;
    let visibleItems: MediaItem[];
    if (enablePagination) {
      if (hasTile) {
        if (this._currentPage === 0) {
          visibleItems = items.slice(0, Math.max(0, itemsPerPage - 1));
        } else {
          const offset = this._currentPage * itemsPerPage - 1;
          visibleItems = items.slice(offset, offset + itemsPerPage);
        }
      } else {
        const startIdx = this._currentPage * itemsPerPage;
        visibleItems = items.slice(startIdx, startIdx + itemsPerPage);
      }
    } else {
      visibleItems = shouldDuplicate ? [...items, ...items] : items;
    }

    // Use effective columns (calculated based on container width)
    const columns = this._effectiveListColumns;
    const isSingleColumn = columns === 1;

    return html`
      <div 
        class="list-wrapper"
        @touchstart="${this._handleTouchStart}"
        @touchmove="${this._handleTouchMove}"
        @touchend="${this._handleTouchEnd}"
        @pointerdown="${this._handlePointerDown}"
        @pointermove="${this._handlePointerMove}"
        @pointerup="${this._handlePointerUp}"
      >
        <div 
          class="list ${enablePagination ? 'paginated' : ''} ${isSingleColumn ? 'single-column' : ''}"
          style="--jf-list-columns: ${columns}"
        >
          ${visibleItems.map((item) => html`
            <jellyha-media-item
                .hass=${this.hass}
                .config=${this._config}
                .item=${item}
                .layout=${'list'}
                .isNextUpHighlight=${this._config.media_type === 'next_up' && item.id === this._mostRecentNextUpItemId}
                @jellyha-action=${this._handleItemAction}
            ></jellyha-media-item>
          `)}
        </div>
        ${enablePagination && totalPages > 1
        ? this._renderPagination(totalPages)
        : nothing}
      </div>
    `;
  }
  /**
   * Render grid with optional pagination
   */
  private _renderGrid(items: MediaItem[], enablePagination: boolean): TemplateResult {
    const itemsPerPage = this._config.items_per_page || this._itemsPerPage;
    const rawMaxPages = this._config.max_pages;
    const maxPagesNum = rawMaxPages ? Number(rawMaxPages) : 0;
    const effectiveMaxPages = (maxPagesNum > 0) ? maxPagesNum : Infinity;
    const hasTile = this._useRouletteTile();
    const totalCount = hasTile ? items.length + 1 : items.length;
    const totalPages = Math.min(Math.ceil(totalCount / itemsPerPage), effectiveMaxPages);

    // Reserve 1 slot on page 0 for the Roulette tile so the grid never spills an extra orphan row
    const shouldDuplicate = !enablePagination && (this._config.auto_swipe_interval || 0) > 0;
    let visibleItems: MediaItem[];
    if (enablePagination) {
      if (hasTile) {
        if (this._currentPage === 0) {
          visibleItems = items.slice(0, Math.max(0, itemsPerPage - 1));
        } else {
          const offset = this._currentPage * itemsPerPage - 1;
          visibleItems = items.slice(offset, offset + itemsPerPage);
        }
      } else {
        const startIdx = this._currentPage * itemsPerPage;
        visibleItems = items.slice(startIdx, startIdx + itemsPerPage);
      }
    } else {
      visibleItems = shouldDuplicate ? [...items, ...items] : items;
    }

    const columns = this._config.columns || 1;
    const isAutoColumns = columns === 1;
    const isHorizontal = !enablePagination && (this._config.auto_swipe_interval || 0) > 0;

    return html`
      <div class="grid-outer">
        <div 
          class="grid-wrapper"
          @touchstart="${this._handleTouchStart}"
          @touchmove="${this._handleTouchMove}"
          @touchend="${this._handleTouchEnd}"
          @pointerdown="${this._handlePointerDown}"
          @pointermove="${this._handlePointerMove}"
          @pointerup="${this._handlePointerUp}"
          @scroll="${!enablePagination ? this._handleScroll : nothing}"
        >
          <div
            class="grid ${enablePagination ? 'paginated' : ''} ${isAutoColumns ? 'auto-columns' : ''} ${isHorizontal ? 'horizontal' : ''}"
            style="--jf-columns: ${columns}; --jf-grid-rows: ${columns}"
          >
            ${this._useRouletteTile() && (!enablePagination || this._currentPage === 0)
              ? this._renderRouletteTile()
              : nothing}
            ${visibleItems.map((item) => html`
                <jellyha-media-item
                    .hass=${this.hass}
                    .config=${this._config}
                    .item=${item}
                    .layout=${'grid'}
                    .isNextUpHighlight=${this._config.media_type === 'next_up' && item.id === this._mostRecentNextUpItemId}
                    @jellyha-action=${this._handleItemAction}
                ></jellyha-media-item>
            `)}
          </div>
        </div>
        ${enablePagination && totalPages > 1
        ? this._renderPagination(totalPages)
        : nothing}
        ${!enablePagination ? this._renderScrollIndicator() : nothing}
      </div>
    `;
  }

  /**
   * Render featured layout: first item of each page as a large hero poster,
   * and the remaining items (default 3) as a compact, height-locked queue beside it.
   */
  private _renderFeatured(items: MediaItem[], enablePagination: boolean): TemplateResult {
    const itemsPerPage = this._getEffectiveItemsPerPage();
    const rawMaxPages = this._config.max_pages;
    const maxPagesNum = rawMaxPages ? Number(rawMaxPages) : 0;
    const effectiveMaxPages = (maxPagesNum > 0) ? maxPagesNum : Infinity;
    const totalPages = Math.min(Math.ceil(items.length / itemsPerPage), effectiveMaxPages);

    const startIdx = this._currentPage * itemsPerPage;
    const pageItems = items.slice(startIdx, startIdx + itemsPerPage);
    const [heroItem, ...sideItems] = pageItems;
    if (!heroItem) return html``;

    const sideColumns = Math.max(1, this._config.columns || 1);
    const sideRows = Math.max(2, Math.min(3, this._config.rows || 3));
    const isCramped = sideColumns >= 3 || this._isFeaturedCramped;

    return html`
      <div 
        class="featured-wrapper"
        @touchstart="${this._handleTouchStart}"
        @touchmove="${this._handleTouchMove}"
        @touchend="${this._handleTouchEnd}"
        @pointerdown="${this._handlePointerDown}"
        @pointermove="${this._handlePointerMove}"
        @pointerup="${this._handlePointerUp}"
      >
        <div class="featured ${sideItems.length === 0 ? 'single' : ''} ${sideColumns > 1 ? 'multi-column' : ''} rows-${sideRows}">
            <div class="featured-hero-container">
              <jellyha-media-item
                class="featured-main"
                .hass=${this.hass}
                .config=${this._config}
                .item=${heroItem}
                .layout=${'featured-hero'}
                .isNextUpHighlight=${this._config.media_type === 'next_up' && heroItem.id === this._mostRecentNextUpItemId}
                @jellyha-action=${this._handleItemAction}
              ></jellyha-media-item>
            </div>
            ${sideItems.length > 0 ? html`
              <div 
                class="featured-side columns-${sideColumns} rows-${sideRows} ${isCramped ? 'cramped' : ''}"
                style="--jf-featured-columns: ${sideColumns}; --jf-featured-rows: ${sideRows};"
              >
                ${sideItems.map((item) => html`
                  <jellyha-media-item
                    class="${isCramped ? 'cramped' : ''}"
                    .hass=${this.hass}
                    .config=${this._config}
                    .item=${item}
                    .layout=${'featured-queue'}
                    .isCramped=${isCramped}
                    .isNextUpHighlight=${this._config.media_type === 'next_up' && item.id === this._mostRecentNextUpItemId}
                    @jellyha-action=${this._handleItemAction}
                  ></jellyha-media-item>
                `)}
              </div>
            ` : nothing}
          </div>
        ${enablePagination && totalPages > 1
        ? this._renderPagination(totalPages)
        : nothing}
      </div>
    `;
  }

  /**
   * Main Pagination Render Dispatcher
   * Decides between standard and smart pagination based on page count
   */
  private _renderPagination(totalPages: number): TemplateResult {
    if (this._config.show_pagination_dots === false) return html``;

    // Hybrid Approach: Use standard simple dots for small counts
    if (totalPages <= 5) {
      return this._renderStandardPagination(totalPages);
    }
    // Use Smart Sliding Dots for larger counts
    return this._renderSmartPagination(totalPages);
  }

  /**
   * Render Standard Pagination (Existing Logic preserved)
   */
  private _renderStandardPagination(totalPages: number): TemplateResult {
    return html`
      <div class="pagination-dots">
        ${Array.from({ length: totalPages }, (_, i) => html`
          <button
            type="button"
            class="pagination-dot ${i === this._currentPage ? 'active' : ''}"
            data-page="${i}"
            @click="${this._onDotClick}"
            aria-label="${i === this._currentPage ? `Page ${i + 1}, current page` : `Go to page ${i + 1}`}"
            aria-current="${i === this._currentPage ? 'true' : 'false'}"
          ></button>
        `)}
      </div>
    `;
  }

  /**
   * Render Smart Sliding Pagination (iOS Style)
   */
  private _renderSmartPagination(totalPages: number): TemplateResult {
    const DOT_SIZE = 8; // width/height
    const GAP = 8;      // gap
    const VISIBLE_DOTS = 5;

    // Calculate translate X to center the current page
    // Window Width = (VISIBLE_DOTS * (DOT_SIZE + GAP)) - GAP
    // 5 * 16 - 8 = 72px

    // Center of Window = 72 / 2 = 36px
    // Center of First Dot (Index 0) = DOT_SIZE/2 = 4px

    // If Page 0 is active:
    // We want Dot 0 center (4px) to be at Window Center (36px).
    // Shift needed = 36 - 4 = 32px to the right.

    // General Formula:
    // Track Position = - (currentPage * (DOT_SIZE + GAP)) + CenterOffset
    // CenterOffset = (WindowWidth / 2) - (DOT_SIZE / 2)

    const singleDotSpace = DOT_SIZE + GAP;
    const windowWidth = (VISIBLE_DOTS * singleDotSpace) - GAP;
    const centerOffset = (windowWidth / 2) - (DOT_SIZE / 2);

    const trackShift = -(this._currentPage * singleDotSpace) + centerOffset;

    return html`
      <div class="pagination-container smart" style="width: ${windowWidth}px">
        <div 
          class="pagination-track" 
          style="transform: translateX(${trackShift}px); width: ${totalPages * singleDotSpace}px"
        >
          ${Array.from({ length: totalPages }, (_, i) => {
      const distance = Math.abs(i - this._currentPage);
      let classes = 'smart-dot';
      if (i === this._currentPage) classes += ' active';
      else if (distance > 2) classes += ' hidden'; // Hide far dots (> 2 steps away)
      else if (distance === 2) classes += ' small'; // Edge dots (2 steps away)

      return html`
              <button
                type="button"
                class="${classes}"
                data-page="${i}"
                @click="${this._onDotClick}"
                aria-label="${i === this._currentPage ? `Page ${i + 1} of ${totalPages}, current page` : `Go to page ${i + 1} of ${totalPages}`}"
                aria-current="${i === this._currentPage ? 'true' : 'false'}"
              ></button>
            `;
    })}
        </div>
      </div>
    `;
  }






  /**
   * Perform configured action
   */
  private _performAction(item: MediaItem, type: 'click' | 'hold' | 'double_tap'): void {
    let action = 'none';

    if (type === 'click') {
      action = this._config.click_action || 'more-info';
    } else if (type === 'hold') {
      action = this._config.hold_action || 'jellyfin';
    } else if (type === 'double_tap') {
      action = this._config.double_tap_action || 'none';
    }

    switch (action) {
      case 'jellyfin':
        this._openExternalUrl(item.jellyfin_url, item);
        break;
      case 'play-client':
        this._playOnClient(item, type);
        break;
      case 'cast':
        this._castMedia(item, type);
        break;
      case 'more-info':
        this._showItemDetails(item);
        break;
      case 'trailer':
        if (item.trailer_url) {
          safeOpenWindow(item.trailer_url, '_blank');
        } else {
          fireEvent(this, 'hass-notification', {
            message: localize(this.hass.locale?.language || this.hass.language, 'no_trailer'),
          });
        }
        break;
      case 'call-service':
        this._callCustomService(item, type);
        break;
      case 'play-browser':
        this._playInBrowser(item, type);
        break;
      case 'none':
      default:
        break;
    }
  }

  private _playInBrowser(item: MediaItem, type: 'click' | 'hold' | 'double_tap' = 'click'): void {
    let subtitleMode = this._config.subtitle_mode;
    let subtitleLanguage = this._config.subtitle_language;
    if (type === 'click') {
      if (this._config.click_subtitle_mode) subtitleMode = this._config.click_subtitle_mode;
      if (this._config.click_subtitle_language) subtitleLanguage = this._config.click_subtitle_language;
    } else if (type === 'hold') {
      if (this._config.hold_subtitle_mode) subtitleMode = this._config.hold_subtitle_mode;
      if (this._config.hold_subtitle_language) subtitleLanguage = this._config.hold_subtitle_language;
    } else if (type === 'double_tap') {
      if (this._config.double_tap_subtitle_mode) subtitleMode = this._config.double_tap_subtitle_mode;
      if (this._config.double_tap_subtitle_language) subtitleLanguage = this._config.double_tap_subtitle_language;
    }

    showJellyHABrowserPlayer({
      hass: this.hass,
      item,
      configEntryId: item.config_entry_id || (item as any).entry_id,
      serverEntityId: this._config.entity,
      subtitleMode,
      subtitleLanguage,
    });
  }

  private async _callCustomService(item: MediaItem, type: 'click' | 'hold' | 'double_tap'): Promise<void> {
    let serviceString = '';
    let customData: Record<string, any> = {};

    if (type === 'click') {
      serviceString = this._config.click_service || this._config.service || '';
      customData = this._config.click_service_data || this._config.service_data || {};
    } else if (type === 'hold') {
      serviceString = this._config.hold_service || this._config.service || '';
      customData = this._config.hold_service_data || this._config.service_data || {};
    } else if (type === 'double_tap') {
      serviceString = this._config.double_tap_service || this._config.service || '';
      customData = this._config.double_tap_service_data || this._config.service_data || {};
    }

    // Build rich payload with all media attributes
    const payload: Record<string, any> = {
      ...customData,
      item_id: item.id,
      title: item.name,
      name: item.name,
      media_type: item.type,
      series_name: item.series_name || null,
      series_id: item.series_id || null,
      season: item.season != null ? item.season : null,
      episode: item.episode != null ? item.episode : null,
      year: item.year || null,
      genres: item.genres || [],
      rating: item.rating || null,
      poster_url: item.poster_url || null,
      series_poster_url: item.series_poster_url || null,
      backdrop_url: item.backdrop_url || null,
      date_created: item.date_added || null,
      date_added: item.date_added || null,
      description: item.description || null,
      overview: item.description || null,
      official_rating: item.official_rating || null,
      last_played_date: item.last_played_date || null,
      // Music attributes (Audio, MusicAlbum, MusicArtist, etc.)
      artist: item.artist_name || item.album_artist || null,
      artist_name: item.artist_name || null,
      album: item.album || null,
      album_artist: item.album_artist || null,
      jellyfin_url: item.jellyfin_url || null,
      is_played: item.is_played ?? false,
      is_favorite: item.is_favorite ?? false,
      runtime_minutes: item.runtime_minutes || null,
      dynamic_range: item.dynamic_range || null,
      video_range: item.video_range || null,
      video_range_type: item.video_range_type || null,
      video_codec: item.video_codec || null,
      dv_profile: item.dv_profile || null,
      path: item.path || null,
      filepath: item.filepath || item.path || null,
      config_entry_id: item.config_entry_id || item.entry_id || null,
      action_type: type,
    };

    // Always fire Home Assistant DOM event so automations can also trigger via event
    fireEvent(this, 'jellyha_item_clicked', payload);

    if (!serviceString) {
      console.warn('JellyHA: "call-service" action selected but no action/service configured.');
      fireEvent(this, 'hass-notification', {
        message: 'No script configured for "Run Script" action. Please select a script in the card editor.',
      });
      return;
    }

    // Parse domain and service name (e.g. "script.play_on_apple_tv" or "media_player.play_media")
    const parts = serviceString.trim().split('.');
    const domain = parts[0];
    const serviceName = parts.slice(1).join('.');

    if (!domain || !serviceName) {
      console.error(`JellyHA: Invalid service name "${serviceString}". Expected format: domain.service (e.g. script.my_script)`);
      fireEvent(this, 'hass-notification', {
        message: `Invalid script/service name: "${serviceString}". Expected format: script.your_script_name`,
      });
      return;
    }

    try {
      await this.hass.callService(domain, serviceName, payload);
    } catch (err: any) {
      console.error(`JellyHA: Failed to call service ${serviceString}`, err);
      fireEvent(this, 'hass-notification', {
        message: `Failed to call ${serviceString}: ${err?.message || err}`,
      });
    }
  }

  private async _castMedia(item: MediaItem, actionType?: string): Promise<void> {
    const entityId = this._config.default_cast_device;
    if (!entityId) {
      console.warn('JellyHA: No default cast device configured');
      return;
    }

    let subtitleMode = this._config.subtitle_mode || 'auto';
    let subtitleLanguage = this._config.subtitle_language;

    if (actionType === 'click') {
      if (this._config.click_subtitle_mode) subtitleMode = this._config.click_subtitle_mode;
      if (this._config.click_subtitle_language) subtitleLanguage = this._config.click_subtitle_language;
    } else if (actionType === 'hold') {
      if (this._config.hold_subtitle_mode) subtitleMode = this._config.hold_subtitle_mode;
      if (this._config.hold_subtitle_language) subtitleLanguage = this._config.hold_subtitle_language;
    } else if (actionType === 'double_tap') {
      if (this._config.double_tap_subtitle_mode) subtitleMode = this._config.double_tap_subtitle_mode;
      if (this._config.double_tap_subtitle_language) subtitleLanguage = this._config.double_tap_subtitle_language;
    }

    try {
      await this.hass.callService('jellyha', 'play_on_chromecast', {
        entity_id: entityId,
        item_id: item.id,
        server_entity_id: this._config.entity,
        ...(item.config_entry_id ? { config_entry_id: item.config_entry_id } : {}),
        subtitle_mode: subtitleMode,
        ...(subtitleLanguage ? { subtitle_language: subtitleLanguage } : {}),
      });
    } catch (err) {
      console.error('JellyHA: Failed to cast media', err);
    }
  }

  private async _playOnClient(item: MediaItem, actionType?: string): Promise<void> {
    const entityId = this._config.default_client_device;
    if (!entityId) {
      console.warn('JellyHA: No default Jellyfin client device configured');
      fireEvent(this, 'hass-notification', {
        message: serverBrandText('No Jellyfin client device configured. Please select a client in the card editor.', this.hass, this._config?.entity, undefined, this._config?.default_client_device),
      });
      return;
    }

    try {
      await this.hass.callService('jellyha', 'session_play', {
        entity_id: entityId,
        item_id: item.id,
        server_entity_id: this._config.entity,
        ...(item.config_entry_id ? { config_entry_id: item.config_entry_id } : {}),
      });
    } catch (err: any) {
      console.error('JellyHA: Failed to play on Jellyfin client', err);
    }
  }

  private _openExternalUrl(url: string | undefined, item?: MediaItem): void {
    let targetUrl = url;

    // Fallback: If url is not set, build it from entity attributes
    if (!targetUrl && item?.id) {
      const entity = this.hass?.states[this._config?.entity];
      const baseUrl = (entity?.attributes?.config_external_url || entity?.attributes?.server_url) as string | undefined;
      if (baseUrl && baseUrl.trim() !== '') {
        const emby = (item.server_type || entity?.attributes?.server_type) === 'emby';
        const base = baseUrl.replace(/\/$/, '');
        targetUrl = `${emby ? base.replace(/\/emby$/i, '') : base}/web/index.html#!/${emby ? 'item' : 'details'}?id=${encodeURIComponent(item.id)}`;
      }
    }

    if (!targetUrl) return;

    // Never rewrite YouTube or external third-party video services
    try {
      const parsed = new URL(targetUrl);
      if (parsed.hostname.includes('youtube.com') || parsed.hostname.includes('youtu.be') || parsed.hostname.includes('vimeo.com')) {
        safeOpenWindow(targetUrl, '_blank');
        return;
      }
    } catch (e) {
      // ignore
    }

    // Check if we have an external URL configured on the entity
    const entity = this.hass?.states[this._config?.entity];
    const externalUrl = entity?.attributes?.config_external_url as string | undefined;

    if (externalUrl && externalUrl.trim() !== '') {
      try {
        // Parse both URLs
        const originalUrlObj = new URL(targetUrl);
        const externalUrlObj = new URL(externalUrl);

        // Replace protocol, host, and port but keep path and search params
        originalUrlObj.protocol = externalUrlObj.protocol;
        originalUrlObj.host = externalUrlObj.host;
        originalUrlObj.port = externalUrlObj.port || '';

        // Note: external URL might include a path prefix (e.g., /jellyfin)
        // If it does, we need to prepend it to the original path.
        // Usually, JellyHA paths start with /web/...
        const extPath = externalUrlObj.pathname === '/' ? '' : externalUrlObj.pathname;
        if (extPath && !originalUrlObj.pathname.startsWith(extPath)) {
          originalUrlObj.pathname = extPath + originalUrlObj.pathname;
        }

        safeOpenWindow(originalUrlObj.toString(), '_blank');
        return;
      } catch (e) {
        console.warn('JellyHA: Failed to parse URLs to inject external URL override, falling back to original', e);
      }
    }

    // Fallback to the original URL and let browser handle it
    safeOpenWindow(targetUrl, '_blank');
  }

  /**
   * Render empty state
   */
  private _renderEmpty(): TemplateResult {
    return html`
      <div class="empty">
        <ha-icon icon="mdi:movie-open-outline"></ha-icon>
        <p>${localize(this.hass.locale?.language || this.hass.language, 'no_media')}</p>
      </div>
    `;
  }

  /**
   * Render error state
   */
  private _renderError(message: string): TemplateResult {
    return html`
      <ha-card>
        <div class="error">
          <ha-icon icon="mdi:alert-circle"></ha-icon>
          <p>${message}</p>
        </div>
      </ha-card>
    `;
  }
  private _getEffectivePlayTargets(): PlayTarget[] {
    if (this._config.enable_custom_play_actions) {
      return this._config.modal_play_actions || [];
    }

    const targets: PlayTarget[] = [];
    if (this._config.default_cast_device) {
      targets.push({
        type: 'cast',
        name: 'Cast to Chromecast',
        device: this._config.default_cast_device,
        icon: 'mdi:cast',
      });
    }

    if (this._config.default_client_device) {
      const lang = this.hass?.locale?.language || this.hass?.language || 'en';
      targets.push({
        type: 'client',
        name: serverBrandText(localize(lang, 'editor.action_play_client') || 'Play on Jellyfin Client', this.hass, this._config?.entity, undefined, this._config?.default_client_device),
        device: this._config.default_client_device,
        icon: 'mdi:television-play',
      });
    }

    if (this._config.enable_browser_player !== false) {
      const lang = this.hass?.locale?.language || this.hass?.language || 'en';
      targets.push({
        type: 'browser',
        name: localize(lang, 'modal.play_in_browser') || 'Play in Browser',
        icon: 'mdi:monitor',
      });
    }

    if (this._config.modal_service) {
      targets.push({
        type: 'script',
        name: getScriptDefaultName(this.hass, this._config.modal_service),
        service: this._config.modal_service,
        service_data: this._config.modal_service_data,
        icon: 'mdi:play',
      });
    } else {
      if (this._config.click_action === 'call-service' && (this._config.click_service || this._config.service)) {
        const svc = this._config.click_service || this._config.service;
        targets.push({
          type: 'script',
          name: getScriptDefaultName(this.hass, svc),
          service: svc,
          service_data: this._config.click_service_data || this._config.service_data,
          icon: 'mdi:play',
        });
      }
      if (this._config.hold_action === 'call-service' && this._config.hold_service) {
        if (!targets.some(t => t.type === 'script' && t.service === this._config.hold_service)) {
          targets.push({
            type: 'script',
            name: getScriptDefaultName(this.hass, this._config.hold_service),
            service: this._config.hold_service,
            service_data: this._config.hold_service_data,
            icon: 'mdi:play',
          });
        }
      }
      if (this._config.double_tap_action === 'call-service' && this._config.double_tap_service) {
        if (!targets.some(t => t.type === 'script' && t.service === this._config.double_tap_service)) {
          targets.push({
            type: 'script',
            name: getScriptDefaultName(this.hass, this._config.double_tap_service),
            service: this._config.double_tap_service,
            service_data: this._config.double_tap_service_data,
            icon: 'mdi:play',
          });
        }
      }
    }
    return targets;
  }

  private async _openRoulette(): Promise<void> {
    let allItems = this._items || [];
    // If this card is displaying episodes/latest_items, fetch the full synced library
    // (cached per library refresh) so Movie Night Roulette draws from every movie.
    if (this._config.tv_content === 'episodes' && this.hass && this._config.entity) {
      if (this._rouletteItemsCache && this._rouletteItemsCache.lastUpdate === this._lastUpdate) {
        allItems = this._rouletteItemsCache.items;
      } else {
        try {
          const res = await this.hass.callWS<{ items: MediaItem[] }>({
            type: 'jellyha/get_items',
            entity_id: this._config.entity,
            server_entity_id: this._config.entity,
          });
          if (res?.items?.length) {
            allItems = res.items;
            this._rouletteItemsCache = { lastUpdate: this._lastUpdate, items: res.items };
          }
        } catch {
          // Fallback to currently loaded items
        }
      }
    }

    showJellyHARouletteModal({
      items: allItems,
      playTargets: this._getEffectivePlayTargets(),
      lang: this.hass?.locale?.language || this.hass?.language || 'en',
      onDetails: (item) => {
        if (this._modal) {
          this._modal.addEventListener(
            'closed',
            () => resumeJellyHARouletteModal(),
            { once: true }
          );
        }
        this._showItemDetails(item);
      },
    });
  }

  private _showItemDetails(item: MediaItem): void {
    if (this._modal) {
      let subtitleMode = this._config.subtitle_mode || 'auto';
      let subtitleLanguage = this._config.subtitle_language;
      if (this._config.click_subtitle_mode) subtitleMode = this._config.click_subtitle_mode;
      if (this._config.click_subtitle_language) subtitleLanguage = this._config.click_subtitle_language;

      this._modal.showDialog({
        item,
        hass: this.hass,
        defaultCastDevice: this._config.default_cast_device,
        defaultClientDevice: this._config.default_client_device,
        serverEntityId: this._config.entity,
        subtitleMode,
        subtitleLanguage,
        playTargets: this._getEffectivePlayTargets(),
        showEntityName: this._config.show_entity_name ?? this._config.show_modal_entity_name,
      });
    }
  }

  private _handleItemDeleted = (e: Event): void => {
    const customEvent = e as CustomEvent<{ itemId: string }>;
    const itemId = customEvent.detail?.itemId;
    if (itemId && this._items && this._items.length > 0) {
      const prevLength = this._items.length;
      this._items = this._items.filter(item => item.id !== itemId);
      if (this._items.length !== prevLength) {
        if (this._mostRecentNextUpItemId === itemId) {
          this._mostRecentNextUpItemId = this._items[0]?.id;
        }
        const totalPages = this._getTotalPages();
        if (this._currentPage >= totalPages && totalPages > 0) {
          this._currentPage = Math.max(0, totalPages - 1);
        }
        this.requestUpdate();
      }
    }
  };

  private _handleSearchInput(e: Event): void {
    const target = e.target as HTMLInputElement;
    this._searchQuery = target.value;
    this._currentPage = 0; // Reset to first page
  }

  private _handleGenreChange(e: Event): void {
    const target = e.target as HTMLSelectElement;
    this._searchGenre = target.value;
    this._currentPage = 0; // Reset to first page
  }

  private _isRouletteEnabled(): boolean {
    return Boolean(
      this._config?.show_roulette &&
      this._config.media_type !== 'series' &&
      this._config.media_type !== 'next_up'
    );
  }

  private _useRouletteTile(): boolean {
    if (!this._isRouletteEnabled()) return false;
    const layout = this._config.layout || 'carousel';
    return this._config.roulette_style === 'tile' && (layout === 'carousel' || layout === 'grid');
  }

  private _getRouletteButtonPlacement(): 'none' | 'header' | 'search' | 'floating' {
    if (!this._isRouletteEnabled() || this._useRouletteTile()) return 'none';
    if (this._config.title) return 'header';
    if (this._config.show_search) return 'search';
    return 'floating';
  }

  private _renderRouletteTriggerButton(compact = false): TemplateResult {
    const lang = this.hass?.locale?.language || this.hass?.language || 'en';
    const titleText = localize(lang, 'roulette.title') || 'Movie Roulette';
    return html`
      <button
        class="roulette-trigger-btn ${compact ? 'search-inline' : ''}"
        @click=${() => this._openRoulette()}
        title="${titleText}"
        aria-label="${titleText}"
      >
        <ha-icon icon="mdi:dice-multiple"></ha-icon>
        ${compact
          ? nothing
          : html`<span>${localize(lang, 'roulette.button') || 'Roulette'}</span>`}
      </button>
    `;
  }

  private _renderRouletteFloatingButton(): TemplateResult {
    const lang = this.hass?.locale?.language || this.hass?.language || 'en';
    const titleText = localize(lang, 'roulette.title') || 'Movie Roulette';
    return html`
      <button
        class="roulette-floating-btn"
        @click=${() => this._openRoulette()}
        title="${titleText}"
        aria-label="${titleText}"
      >
        <ha-icon icon="mdi:dice-multiple"></ha-icon>
      </button>
    `;
  }

  private _renderRouletteTile(): TemplateResult {
    const lang = this.hass?.locale?.language || this.hass?.language || 'en';
    const titleText = localize(lang, 'roulette.title') || 'Movie Roulette';
    const readyText = localize(lang, 'roulette.ready_title') || 'Ready to Roll?';
    return html`
      <div
        class="roulette-poster-tile"
        role="button"
        tabindex="0"
        title="${titleText}"
        aria-label="${titleText}"
        @click=${() => this._openRoulette()}
        @keydown=${(e: KeyboardEvent) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            void this._openRoulette();
          }
        }}
      >
        <div class="roulette-tile-poster">
          <span class="roulette-tile-mark">?</span>
        </div>
        ${this._config.show_title !== false
          ? html`
              <div class="roulette-tile-title">${titleText}</div>
              ${this._config.show_year !== false
                ? html`<div class="roulette-tile-subtitle">${readyText}</div>`
                : nothing}
            `
          : nothing}
      </div>
    `;
  }

  private _renderSearchBar(allItems: MediaItem[], includeRoulette = false): TemplateResult {
    // Collect all unique genres from the current items (before filtering by search/genre)
    // to populate the dropdown.
    // Note: We should probably use 'this._items' (raw items) instead of filtered 'items' passed to renderLayout
    // to ensure the genre list is complete.
    const genres = new Set<string>();
    (this._items || []).forEach(item => {
      if (item.genres) {
        item.genres.forEach(g => genres.add(g));
      }
    });
    const sortedGenres = Array.from(genres).sort();

    const lang = this.hass.locale?.language || this.hass.language;

    return html`
      <div class="search-container">
        <div class="search-input-wrapper">
          <ha-icon icon="mdi:magnify" class="search-icon"></ha-icon>
          <input 
            type="text" 
            class="search-input" 
            placeholder="${localize(lang, 'search.placeholder_title')}"
            .value="${this._searchQuery}"
            @input="${this._handleSearchInput}"
          />
          ${this._searchQuery ? html`
            <button class="clear-search" @click="${() => { this._searchQuery = ''; this._currentPage = 0; }}">
              <ha-icon icon="mdi:close"></ha-icon>
            </button>
          ` : nothing}
        </div>
        
        <div class="search-select-wrapper">
          <select class="search-select" @change="${this._handleGenreChange}" .value="${this._searchGenre}">
             <option value="">${localize(lang, 'search.all_genres')}</option>
             ${sortedGenres.map(genre => html`
               <option value="${genre}">${genre}</option>
             `)}
          </select>
          <ha-icon icon="mdi:chevron-down" class="select-icon"></ha-icon>
        </div>
        ${includeRoulette ? this._renderRouletteTriggerButton(true) : nothing}
      </div>
    `;
  }
}

declare global {
  interface HTMLElementTagNameMap {
    'jellyha-library-card': JellyHALibraryCard;
  }
}

