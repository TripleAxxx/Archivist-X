from pathlib import Path

"""
This module is the input-loading component of Endpoint Intelligence.
Its job is simple: collect reconnaissance data from the existing output files
and make it available to the rest of the Python program in a predictable structure.
"""

def load_endpoints(live_apis, all_urls, potential_leaks):
    datasets = {}
    warnings = []

    files = {
        "live_apis": live_apis,
        "all_urls": all_urls,
        "potential_leaks": potential_leaks
    }

    for name, value in files.items():
        path = Path(value)

        if not path.exists():
            warnings.append(f"{name} file doesn't exist: {path}")
        elif not path.is_file():
            warnings.append(f"{name} path exists but is not a regular file: {path}")
        else:
            datasets[name] = []
            text = path.read_text(encoding="utf-8")
            for line in text.splitlines():
                clean = line.strip()
                if clean:
                    datasets[name].append(clean)

    return datasets, warnings
