# gdb python: OSSL_RECORD_LAYER.enc_ctx of the TLS record layer (ssl/record/methods), not QUIC's
# same-named struct: take the type from a record-layer function's parameter.
import gdb
for fn in ("tls_free", "tls_set1_bio", "tls_default_read_n", "tls_write_records_default"):
    try:
        sym = gdb.lookup_global_symbol(fn) or gdb.lookup_static_symbol(fn)
        if sym is None:
            continue
        t = sym.type.fields()[0].type.target().strip_typedefs()
        for f in t.fields():
            if f.name == "enc_ctx":
                print("rl_enc_ctx", f.bitpos // 8)
                raise SystemExit
    except SystemExit:
        break
    except Exception:
        continue
