
from services.controller_service import (
    start_controller,
    controller_status,
    stop_controller
)

print("\n--- TEST 1 : Demarrage OS-Ken ---")
print(start_controller())

print("\n--- TEST 2 : Verification du statut ---")
print(controller_status())

print("\n--- TEST 3 : Arret OS-Ken ---")
print(stop_controller())

print("\n--- TEST TERMINE ---")
