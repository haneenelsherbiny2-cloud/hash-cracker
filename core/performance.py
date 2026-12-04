import time
import statistics

from core.brute_force_engine import brute_force_attack
from core.parallel_engine import workers



def measure_performance(start, end, attempts):

    elapsed_time = end - start

    if elapsed_time < 0:
        raise ValueError("Invalid time interval")

    throughput = (
        attempts / elapsed_time
        if elapsed_time > 0 else 0
    )

    return {
        "elapsed_time": elapsed_time,
        "attempts": attempts,
        "throughput": throughput
    }


def calculate_speedup(sequential_time, parallel_time):

    if sequential_time < 0 or parallel_time <= 0:
        raise ValueError("Invalid execution times")

    return sequential_time / parallel_time


def run_benchmark(target_hash, algorithm, settings):

    benchmark_results = []

    # Sequential baseline
    start = time.perf_counter()

    sequential = brute_force_attack(
        target_hash,
        algorithm,
        settings
    )

    end = time.perf_counter()

    sequential_metrics = measure_performance(
        start,
        end,
        sequential["attempts"]
    )

    benchmark_results.append({
        "method": "Sequential",
        "workers": 1,
        "status": sequential["status"],
        **sequential_metrics
    })

    # Parallel experiments
    for worker_count in [2, 4, 8]:

        start = time.perf_counter()

        parallel = workers(
            target_hash,
            algorithm,
            settings,
            num_workers=worker_count,
            timeout=60
        )

        end = time.perf_counter()

        parallel_metrics = measure_performance(
            start,
            end,
            parallel["attempts"]
        )

        benchmark_results.append({
            "method": "Parallel",
            "workers": worker_count,
            "status": parallel["status"],
            **parallel_metrics
        })

    # Calculate speedup
    sequential_time = benchmark_results[0]["elapsed_time"]

    for result in benchmark_results:

        result["speedup"] = calculate_speedup(
            sequential_time,
            result["elapsed_time"]
        )

    return benchmark_results



def run_repeated_benchmark(
    target_hash,
    algorithm,
    settings,
    repetitions=5
):

    all_runs = []

    for run_number in range(repetitions):

        print(f"Running benchmark {run_number + 1}/{repetitions}")

        results = run_benchmark(
            target_hash,
            algorithm,
            settings
        )

        all_runs.append(results)

    final_results = []

    for index in range(4):

        experiments = [
            run[index] for run in all_runs
        ]

        median_time = statistics.median(
            item["elapsed_time"] for item in experiments
        )

        median_attempts = statistics.median(
            item["attempts"] for item in experiments
        )

        throughput = (
            median_attempts / median_time
            if median_time > 0 else 0
        )

        final_results.append({
            "method": experiments[0]["method"],
            "workers": experiments[0]["workers"],
            "status": experiments[0]["status"],
            "elapsed_time": median_time,
            "attempts": median_attempts,
            "throughput": throughput
        })

    baseline = final_results[0]["elapsed_time"]

    for result in final_results:

        result["speedup"] = (
            baseline / result["elapsed_time"]
            if result["elapsed_time"] > 0 else 0
        )

    return final_results

