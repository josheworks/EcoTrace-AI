# ADOMO Developer Quickstart

The Python distribution in this checkout is named `ecotrace-ai` and its import package is `ecotrace`. These identifiers are used by the SDK.

## Requirements

- Python 3.10 or newer
- A local copy of the ADOMO repository

## Run your first example

From the repository root:

    python -B -m examples.basic_tracking

## Expected results

The example records two sample AI requests and prints their
request IDs and the total number of events in the session.

Expected final line:

    Total events in session: 2

## Troubleshooting

### ModuleNotFoundError

Check that your Python environment is active and that you are
running the command from the repository root.

### No events appear after restarting

The basic example uses in-memory storage. Events last only
for the current session.

## Next steps

See [the existing quickstart](./QUICKSTART.md) for additional examples and setup guidance.

## Install from source

From the repository root, create a virtual environment:

    python3 -m venv .venv
    source .venv/bin/activate

Install the project:

    python -m pip install -e .

Verify the installation:

    python -B -m examples.basic_tracking

The example should finish with:

    Total events in session: 2

## Local SQLite example

From the repository root, run

    python -B -m examples.dx_local_tracking

Expected output

    Request ID: ...
    Events recorded: 1

The example uses temporary local storage and synthetic data.

## Python compatibility

The package declares Python >=3.10. The example and test were verified on Python 3.14.4. Python 3.10 compatibility has not been tested.
