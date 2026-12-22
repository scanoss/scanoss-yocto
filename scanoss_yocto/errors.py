"""The error this tool raises when it cannot go on."""


class ScanossYoctoError(Exception):
    """The run cannot continue; the message tells the user why. Only cli.py ends the program."""
