
from datetime import datetime, timezone


def normalize_timestamp(value):
    """
    Convertit un timestamp Suricata ou Zeek
    en date ISO 8601 exprimée en UTC.

    Exemples :
    - 1795959445.0
    - 2026-11-29T13:37:26.882614+0100

    Résultat :
    - 2026-11-29T12:37:26.882614Z
    """

    if value is None:
        return None

    try:
        # Cas 1 : timestamp numérique de Zeek
        if isinstance(value, (int, float)):
            date = datetime.fromtimestamp(
                value,
                tz=timezone.utc
            )

        # Cas 2 : timestamp ISO de Suricata
        elif isinstance(value, str):
            date = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )

            # Si le fuseau horaire est absent,
            # on considère que la date est déjà en UTC.
            if date.tzinfo is None:
                date = date.replace(tzinfo=timezone.utc)

            date = date.astimezone(timezone.utc)

        else:
            return None

        return date.isoformat(timespec="microseconds").replace(
            "+00:00", "Z"
        )

    except (ValueError, TypeError, OverflowError, OSError):
        return None


def normalize_protocol(value):
    """
    Uniformise le nom du protocole en majuscules.
    """

    if value is None:
        return None

    return str(value).upper()
