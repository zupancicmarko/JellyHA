import type { HomeAssistant, MediaItem } from './types';

type ServerBrand = 'Jellyfin' | 'Emby';

const knownBrand = (value: unknown): ServerBrand | undefined =>
    value === 'emby' ? 'Emby' : value === 'jellyfin' ? 'Jellyfin' : undefined;

const entryIdOf = (attrs?: Record<string, unknown>): unknown =>
    attrs?.config_entry_id || attrs?.entry_id;

/** Resolve the product of the selected item or server, never a random instance. */
export function resolveServerBrand(
    hass?: HomeAssistant,
    entityId?: string,
    item?: Pick<MediaItem, 'server_type' | 'entry_id' | 'config_entry_id'>,
    fallbackEntityId?: string,
): ServerBrand {
    const itemBrand = knownBrand(item?.server_type);
    if (itemBrand) return itemBrand;

    const states = hass?.states || {};
    const attrs = entityId ? states[entityId]?.attributes : undefined;
    const fallbackAttrs = fallbackEntityId ? states[fallbackEntityId]?.attributes : undefined;
    const proxyEntry = String(attrs?.media_content_id || attrs?.entity_picture || '')
        .match(/\/api\/jellyha\/(?:stream|image)\/([a-zA-Z0-9_-]+)\//i)?.[1];
    const entryId = item?.config_entry_id || item?.entry_id || entryIdOf(attrs) || proxyEntry;
    if (entryId) {
        const direct = (entryIdOf(attrs) === entryId ? knownBrand(attrs?.server_type) : undefined);
        if (direct) return direct;
        const matching = Object.values(states).find(
            state => entryIdOf(state.attributes) === entryId && knownBrand(state.attributes?.server_type)
        );
        // A legacy entry without server_type is Jellyfin. Do not borrow another
        // entry's product, even if an Emby server is also configured.
        return knownBrand(matching?.attributes?.server_type) || 'Jellyfin';
    }

    const direct = knownBrand(attrs?.server_type);
    if (direct) return direct;
    const fallback = knownBrand(fallbackAttrs?.server_type);
    if (fallback) return fallback;
    const fallbackEntry = entryIdOf(fallbackAttrs);
    if (fallbackEntry) {
        const matching = Object.values(states).find(
            state => entryIdOf(state.attributes) === fallbackEntry && knownBrand(state.attributes?.server_type)
        );
        return knownBrand(matching?.attributes?.server_type) || 'Jellyfin';
    }
    // A generic cast entity may have no entry association. Only infer the
    // product if all known JellyHA entry types agree.
    const brands = new Set(Object.values(states)
        .filter(state => entryIdOf(state.attributes))
        .map(state => knownBrand(state.attributes?.server_type))
        .filter((brand): brand is ServerBrand => brand !== undefined));
    return brands.size === 1 ? [...brands][0] : 'Jellyfin';
}

/** Change stock UI text only, not IDs, API values or user-defined names. */
export function serverBrandText(
    text: string,
    hass?: HomeAssistant,
    entityId?: string,
    item?: Pick<MediaItem, 'server_type' | 'entry_id' | 'config_entry_id'>,
    fallbackEntityId?: string,
): string {
    return text.replace(/\bJellyfin\b/g, resolveServerBrand(hass, entityId, item, fallbackEntityId));
}
