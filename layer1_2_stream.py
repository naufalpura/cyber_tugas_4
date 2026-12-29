from __future__ import annotations

import argparse
import sys
from pathlib import Path

import common


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Simulasi Layer 1-2 (traffic) ke Layer 3 (AI) dan Layer 5 (SOAR)."
    )
    parser.add_argument("--benign", type=int, default=common.DEFAULT_SCENARIOS["BENIGN"])
    parser.add_argument("--scan", type=int, default=common.DEFAULT_SCENARIOS["PORT_SCAN"])
    parser.add_argument("--brute", type=int, default=common.DEFAULT_SCENARIOS["BRUTE_FORCE"])
    parser.add_argument(
        "--evasion",
        type=int,
        default=common.DEFAULT_SCENARIOS["EVASION_SLOW_RATE"],
    )
    parser.add_argument(
        "--mode",
        choices=["local", "http"],
        default="local",
        help="local: model dan SOAR dijalankan in-process; http: panggil Layer 3/5 via HTTP.",
    )
    parser.add_argument(
        "--api-url",
        default="http://127.0.0.1:8017/predict",
        help="Endpoint Layer 3 saat mode http.",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--delay-ms", type=int, default=0)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Hapus alerts.jsonl, blocked_ips.log, dan summary sebelum simulasi.",
    )
    parser.add_argument(
        "--summary-path",
        default=str(common.SUMMARY_PATH),
    )
    return parser.parse_args(argv)


def print_metrics(result: dict) -> None:
    binary = result["metrics"].get("binary", {})
    multiclass = result["metrics"].get("multiclass", {})
    counts = result["metrics"].get("counts", {})

    print("\n" + "=" * 62)
    print("[METRICS] HASIL EVALUASI KUANTITATIF")
    print("=" * 62)
    print(f"Total sampel evaluasi : {counts.get('total', 0)}")
    print(
        "Confusion matrix (binary): "
        f"TP={binary.get('tp')}, TN={binary.get('tn')}, "
        f"FP={binary.get('fp')}, FN={binary.get('fn')}"
    )
    print(f"Precision              : {binary.get('precision', 0):.4f} ({binary.get('precision', 0) * 100:.2f}%)")
    print(f"Recall                 : {binary.get('recall', 0):.4f} ({binary.get('recall', 0) * 100:.2f}%)")
    print(f"F1-Score               : {binary.get('f1', 0):.4f} ({binary.get('f1', 0) * 100:.2f}%)")
    print(f"FPR                    : {binary.get('fpr', 0):.4f} ({binary.get('fpr', 0) * 100:.2f}%)")
    print(f"Accuracy binary        : {binary.get('accuracy', 0):.4f} ({binary.get('accuracy', 0) * 100:.2f}%)")

    if multiclass:
        print(f"Accuracy multi-kelas   : {multiclass.get('accuracy', 0):.4f}")
        print("Per kelas:")
        for name, values in multiclass.get("per_class", {}).items():
            print(
                f"  {name:<16} precision={values['precision']:.3f} "
                f"recall={values['recall']:.3f} f1={values['f1']:.3f} "
                f"support={values['support']}"
            )

    rows = [row for row in result["rows"] if row["scenario"] != "WHITELIST_TEST"]
    if rows:
        avg_mttd = sum(row["latency_ms"] for row in rows) / len(rows)
        avg_mttr = (
            sum(row["mttr_ms"] for row in rows if row["mttr_ms"] > 0)
            / max(1, sum(1 for row in rows if row["mttr_ms"] > 0))
        )
        avg_e2e = sum(row["e2e_ms"] for row in rows) / len(rows)
        print(f"Avg MTTD (AI)          : {avg_mttd:.2f} ms")
        print(f"Avg MTTR (SOAR)        : {avg_mttr:.2f} ms")
        print(f"Avg end-to-end         : {avg_e2e:.2f} ms")

    print("\nAksi SOAR:")
    for action, count in sorted(result["soar_counts"].items(), key=lambda item: -item[1]):
        print(f"  {count:>4}  {action}")

    if result.get("blocked_ips"):
        print(f"\nIP terblokir: {', '.join(result['blocked_ips'])}")

    print("\nPer skenario:")
    for kind in common.SCENARIO_ORDER:
        subset = [row for row in rows if row["scenario"] == kind]
        if not subset:
            continue
        attacks = sum(1 for row in subset if row["true_label"] != 0)
        detected = sum(
            1
            for row in subset
            if row["true_label"] != 0 and row["prediction"] != "BENIGN"
        )
        benign = sum(1 for row in subset if row["true_label"] == 0)
        false_alarm = sum(
            1
            for row in subset
            if row["true_label"] == 0 and row["prediction"] != "BENIGN"
        )
        print(
            f"  {kind:<22} total={len(subset):<3} attack={attacks:<3} "
            f"detected={detected:<3} benign={benign:<3} false_alarm={false_alarm}"
        )

    whitelist = result.get("whitelist", {})
    if whitelist:
        row = whitelist.get("row", {})
        print("\n[WHITELIST] Uji Whitelist (192.168.1.1):")
        print(
            f"  Prediksi={row.get('prediction')} | "
            f"Score={row.get('threat_score')} | "
            f"SOAR={whitelist.get('action')}"
        )


def main(argv=None) -> int:
    args = parse_args(argv)
    counts = {
        "BENIGN": args.benign,
        "PORT_SCAN": args.scan,
        "BRUTE_FORCE": args.brute,
        "EVASION_SLOW_RATE": args.evasion,
    }

    print("=" * 62)
    print("[START] Simulasi End-to-End Deteksi Intrusi")
    print("Layer 1-2: traffic generation -> Layer 3: AI inference -> Layer 5: SOAR")
    print("=" * 62)
    print(f"Mode            : {args.mode}")
    print(f"Total aliran    : {sum(counts.values())} (+ 1 uji whitelist)")
    print(f"Skenario        : {counts}")
    print(f"Seed            : {args.seed}")
    print(f"Reset log       : {args.reset}")
    if args.mode == "http":
        print(f"Endpoint Layer 3: {args.api_url}")
    else:
        print("Mode lokal      : model.joblib dan logika SOAR dijalankan in-process")
    print("=" * 62)

    last_bucket = -1

    def progress(completed: int, total: int, row: dict) -> None:
        nonlocal last_bucket
        bucket = int(completed / max(1, total) * 10)
        if bucket != last_bucket or completed == total:
            last_bucket = bucket
            print(
                f"  ... {completed:>4}/{total:<4} ({completed * 100 // max(1, total):>3}%) "
                f"| {row['scenario']:<20} -> {row['prediction']:<14} "
                f"score={row['threat_score']:.2f} | {row['soar_action']}"
            )

    try:
        result = common.simulate(
            counts=counts,
            seed=args.seed,
            backend=args.mode,
            api_url=args.api_url,
            timeout=args.timeout,
            delay_ms=max(0, args.delay_ms),
            reset=args.reset,
            progress=progress,
        )
    except FileNotFoundError as exc:
        print(f"\n[ERROR] {exc}")
        print("Pastikan model.joblib ada atau jalankan train_model.py / halaman Pelatihan.")
        return 1
    except Exception as exc:
        print(f"\n[ERROR] Simulasi gagal: {exc}")
        if args.mode == "http":
            print("Pastikan Layer 3 dan Layer 5 berjalan:")
            print("  uvicorn layer3_ai_api:app --host 127.0.0.1 --port 8017")
            print("  uvicorn layer5_soar:app --host 127.0.0.1 --port 8015")
        return 1

    print_metrics(result)
    common.save_summary(result, args.summary_path)
    print(f"\n[SAVE] Summary disimpan: {Path(args.summary_path).resolve()}")
    print(f"[SAVE] Alert log     : {common.ALERT_LOG.resolve()}")
    print(f"[SAVE] Blocked log   : {common.BLOCKED_LOG.resolve()}")
    print(f"[TIME] Durasi        : {result['duration_s']:.2f} detik")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())