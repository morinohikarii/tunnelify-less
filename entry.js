/* Entrypoint for the deployed Worker.
 *
 * worker.js exports many helpers (VERSION, buildVlessLink, ...) for the
 * Node unit tests, but the Workers runtime rejects a main module whose
 * named exports are not functions / ExportedHandlers (a string const
 * such as VERSION fails startup with "Incorrect type for map entry").
 * This wrapper re-exports ONLY the default handler, so the deployed
 * bundle has a single export. Tests keep importing worker.js directly.
 */
import worker from "./worker.js";

export default worker;
