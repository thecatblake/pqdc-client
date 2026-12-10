/* The only C in the client: `lean.h` defines object access as `static inline`
 * functions, so Rust cannot call it directly. */
#include <lean/lean.h>
#include <string.h>

extern void lean_initialize_runtime_module(void);
extern lean_object *runtime_initialize_EthLib_Cryptography_Exports_Sha256(uint8_t builtin);
extern lean_object *eth_sha256(lean_object *data);

/* Initialize the Lean runtime and the SHA-256 module. Call once, from one thread.
 * Returns 0 on success. */
int pqdc_ethlib_init(void) {
  lean_initialize_runtime_module();
  lean_object *res = runtime_initialize_EthLib_Cryptography_Exports_Sha256(1);
  if (!lean_io_result_is_ok(res)) {
    lean_dec(res);
    return 1;
  }
  lean_dec_ref(res);
  lean_io_mark_end_initialization();
  return 0;
}

/* SHA-256 of `len` bytes at `data`, written to `out`. */
void pqdc_ethlib_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
  lean_object *input = lean_alloc_sarray(1, len, len);
  memcpy(lean_sarray_cptr(input), data, len);
  /* The export takes ownership of `input`. */
  lean_object *digest = eth_sha256(input);
  memcpy(out, lean_sarray_cptr(digest), 32);
  lean_dec(digest);
}
