# Experimental Emby support

This change builds on JellyHA 1.9.0 (upstream commit
`c921be9dc652b821e159349ea623761f27259f85`). It is not a separate integration
and is not an official release.

## Add a server

1. Back up your Home Assistant configuration and the installed
   `custom_components/jellyha` directory. Test on a separate HA installation
   if possible. Replacing the directory affects *all* JellyHA entries.
2. Install this branch, restart HA and reload the frontend.
3. Add a JellyHA integration entry. Choose **Auto**, **Emby**, or **Jellyfin**.
4. Enter the server URL, choose API key or username/password authentication,
   select a user and libraries, and set a distinct instance label (e.g. Emby).
5. Select the corresponding library and now-playing entities in the existing
   JellyHA cards. Never point two servers' cards at the same entity.

Existing entries lacking the server type use Jellyfin. Their integration domain,
services, entity unique IDs, resource names and YAML card types remain unchanged.
Emby entries receive a separate config-entry unique-ID namespace.

## Implementation

- `emby_api.py` subclasses the existing API client instead of duplicating
  the integration. Emby-specific URL routing, authentication, user endpoints,
  commands, native segment markers and response handling are concentrated here.
- Emby supports decimal item IDs alongside UUIDs. IDs remain validated.
- Emby REST requests reject redirects to avoid forwarding credentials.
- The Emby WebSocket endpoint has fallback paths. Existing Jellyfin routing
  is retained. The existing HLS proxy handles the Emby URL prefix.
- Internal fields and services named after Jellyfin are deliberately preserved
  for backward compatibility. The frontend recognizes Emby item IDs,
  server-specific item links and scopes metadata by the selected entry when known.
- Server storage metrics remain unavailable for Emby, rather than reporting
  a false capacity.

API references:
- https://dev.emby.media/reference/RestAPI.html
- https://dev.emby.media/doc/restapi/index.html

## Test status

The 15 tests in `tests/test_emby_support.py` run without Home Assistant using
mocked API responses. They cover product detection, REST roots and authentication,
user/item/library routes, commands, redirects, legacy Jellyfin behavior,
native markers, numeric item IDs and WebSocket session messages.

Run: `python tests/test_emby_support.py -v`.

Python compilation and a JavaScript syntax check passed. The full Python suite
was blocked by 26 dependency/import errors (including missing voluptuous),
which also occurred on the unchanged upstream snapshot. The distributed
frontend bundle was edited to mirror source changes because the npm dependencies
were not available in the execution environment. Its old source-map reference
has been removed. Before merging, regenerate the bundle and source map with
`npm ci && npm run build`, then run `npm test -- --run` and the full Python
suite in an environment with the project's test dependencies.

## Live validation checklist (not yet completed)

- [ ] Existing Jellyfin entry unchanged after update
- [ ] New Emby entry via API key and login
- [ ] Two concurrent servers, independent libraries and controls
- [ ] Library counts, posters, search, details, favorites and watched status
- [ ] Now playing and live WebSocket updates
- [ ] Play/pause, seek, volume, stop and client transfers
- [ ] Browser, cast, direct play, transcoding and subtitles
- [ ] Live TV, music, skip-intro/credits and library scans where supported
- [ ] HACS/hassfest and frontend build and regression tests

Do not claim full feature parity until those tests have been completed. Server
version, permissions, Emby licensing, client capabilities and installed plugins
can affect available features.

## Server-specific display labels

The integration keeps the JellyHA domain, existing entity unique IDs, card YAML,
services and user-defined names. Device model and version-sensor labels use the
configured server product. Authentication and options forms display the selected
product when known. Dashboard labels select the product by item, entity or
config-entry identity (including generic cast players using the signed proxy).
The integration name and global action descriptions remain shared; the latter
refer to both products. Existing manually renamed entities are not renamed.

Run `node --test tests/test_server_brand.mjs` with Node 24+ for the offline
label regression tests. They cover separate Jellyfin and Emby entries, legacy
Jellyfin, generic cast, explicit item scope and German labels. The included
frontend bundle contains the mirrored source changes; regenerate it and its
source map using Vite before an official release.
