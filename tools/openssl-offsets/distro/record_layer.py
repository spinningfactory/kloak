# gdb python: OSSL_RECORD_LAYER fields of the TLS record layer (ssl/record/methods), not QUIC's
# same-named struct: take the type from a record-layer function's parameter. enc_ctx is the
# chain's; padding (the callback's wrapper), block_padding and hs_padding (3.4+) are its TLS 1.3
# record padding (ossl_write_pads in the data plane).
import gdb
FIELDS = {"enc_ctx": "rl_enc_ctx", "padding": "rl_padding", "block_padding": "rl_block_padding",
          "hs_padding": "rl_hs_padding"}
for fn in ("tls_free", "tls_set1_bio", "tls_default_read_n", "tls_write_records_default"):
    try:
        sym = gdb.lookup_global_symbol(fn) or gdb.lookup_static_symbol(fn)
        if sym is None:
            continue
        t = sym.type.fields()[0].type.target().strip_typedefs()
        found = [(FIELDS[f.name], f.bitpos // 8) for f in t.fields() if f.name in FIELDS]
        if any(k == "rl_enc_ctx" for k, _ in found):
            for k, v in found:
                print(k, v)
            break
    except Exception:
        continue
