# These original script-style checks run in child processes because
# test_safety replaces Scapy modules. Never leak its stubs to other tests.
collect_ignore = ["test_safety.py", "test_database.py", "test_normal_user.py", "test_scanner.py"]
