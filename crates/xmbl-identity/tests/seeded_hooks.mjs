// Module hooks for the FHE / KEM parity harnesses: `node:crypto` as imported by the identity package's own sources
// resolves to seeded_crypto.mjs, whose `randomBytes` draws from the stream the Rust test also draws from.
export async function resolve(specifier, context, next) {
  if ((specifier === 'node:crypto' || specifier === 'crypto') && /\/packages\/identity\/src\/[^/]+\.js$/.test(context.parentURL ?? '')) {
    return { url: new URL('./seeded_crypto.mjs', import.meta.url).href, shortCircuit: true };
  }
  return next(specifier, context);
}
