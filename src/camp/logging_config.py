"""
Logging configuration for CAMP.

Provides standard structured logging across the package, configurable
via CLI flags for different levels of verbosity.
"""

import logging
import sys

def setup_logging(verbose: bool = False, quiet: bool = False) -> None:
    """
    Configure global logging for the CAMP application.
    
    Args:
        verbose: If True, set log level to DEBUG
        quiet: If True, set log level to WARNING to suppress standard info
    """
    level = logging.INFO
    if quiet:
        level = logging.WARNING
    elif verbose:
        level = logging.DEBUG
        
    # Remove existing handlers if any
    for handler in logging.root.handlers[:]:
        logging.root.removeHandler(handler)
        
    logging.basicConfig(
        level=level,
        format='%(levelname)s: %(message)s',
        stream=sys.stderr
    )
    
    # Silence third-party noise if needed
    urllib_logger = logging.getLogger("urllib3")
    if not verbose:
        urllib_logger.setLevel(logging.WARNING)

def get_logger(name: str) -> logging.Logger:
    """
    Get a pre-configured logger for a module.
    
    Args:
        name: The name of the module (typically __name__)
        
    Returns:
        A configured logging instance
    """
    return logging.getLogger(name)
