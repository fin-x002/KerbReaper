"""Logging helper.

Keeps the original tool's output style:

* ``[*]`` info, ``[+]`` success, ``[-]`` warning, ``[!]`` error
* ``-v``  -> verbose messages, ``-vv`` -> debug messages
* ``-q``  -> silence all log output (hashes still go to stdout / file)

No easter-egg art: verbosity levels above 2 are simply treated as debug.
"""

from rich.console import Console

console = Console()


class Logger:
    """Simple verbosity-aware logger built on rich."""

    def __init__(self, verbosity=0, quiet=False):
        self.verbosity = verbosity
        self.quiet = quiet

    def debug(self, message):
        if self.verbosity >= 2:
            console.print("[yellow3][DEBUG][/yellow3] {}".format(message), highlight=False)

    def verbose(self, message):
        if self.verbosity >= 1:
            console.print("[blue][VERBOSE][/blue] {}".format(message), highlight=False)

    def info(self, message):
        if not self.quiet:
            console.print("[bold blue][*][/bold blue] {}".format(message), highlight=False)

    def success(self, message):
        if not self.quiet:
            console.print("[bold green][+][/bold green] {}".format(message), highlight=False)

    def warning(self, message):
        if not self.quiet:
            console.print("[bold orange3][-][/bold orange3] {}".format(message), highlight=False)

    def error(self, message):
        if not self.quiet:
            console.print("[bold red][!][/bold red] {}".format(message), highlight=False)


# Module-level logger shared by ldap_client / kerberos / cli.
# cli.main() configures it from the parsed -v / -q flags before doing
# any work, so importing the modules never produces output by itself.
logger = Logger()


def configure_logger(verbosity=0, quiet=False):
    """(Re)configure the shared logger; returns it for convenience."""
    logger.verbosity = verbosity
    logger.quiet = quiet
    return logger
