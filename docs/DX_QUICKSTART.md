# ADOMO Developer Quickstart

The Python distribution in this checkout is named `ecotrace-ai` and its import package is `ecotrace`.

## 1. Prepare your environment

Requirements are Python 3.10 or newer and a local copy of the repository. From the repository root, create and activate a virtual environment:

    python3 -m venv .venv
    source .venv/bin/activate

## 2. Install from source

With the environment active, install the project:

    python -m pip install -e .

## 3. Run the basic example

From the repository root:

    python -B -m examples.basic_tracking

The example records two sample requests in memory. The final line should be:

    Total events in session: 2

## 4. Try local SQLite tracking

    python -B -m examples.dx_local_tracking

Expected output

    Request ID: ...
    Events recorded: 1

The example uses temporary local storage and synthetic data.

## Troubleshooting

### ModuleNotFoundError

Activate the virtual environment, repeat the installation step, and run the command from the repository root.

### No events appear after restarting

The basic example uses in-memory storage for the current session. The SQLite example uses a temporary database that is removed after the example finishes.

## Further reading

See [the existing quickstart](./QUICKSTART.md) for additional examples and setup guidance.

## Python compatibility

The package declares Python >=3.10. The example and test were verified on Python 3.14.4. Python 3.10 compatibility has not been tested.
