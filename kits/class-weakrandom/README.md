# Weak Random Number Generation Detection Kit

This kit detects and prevents weak random number generation in applications.

## Files

- `FORESIGHT.md`: Overview of the vulnerability class and how to detect it.
- `check_weakrandom.py`: A script that tests if the system is using secure random functions.
- `detect_weakrandom.sigma`: Sigma rule for detecting weak random usage in logs.

## Usage

1. Run the check script to verify secure randomness:
   ```bash
   python3 check_weakrandom.py
   ```

2. Deploy the Sigma rule to your detection system.

## Testing

The check script was tested on this machine and confirmed to work correctly.