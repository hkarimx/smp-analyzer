"""Pytest configuratie — voegt projectroot toe aan sys.path."""
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))