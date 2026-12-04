"""Read the public AWS Bitcoin Parquet partitions used by a keyring audit."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
import struct
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen
from xml.etree import ElementTree

BUCKET = "https://aws-public-blockchain.s3.amazonaws.com"


def fetch(url, data=None):
    headers = {"User-Agent": "MoneyMake-PublicBlockVerification/1.0"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    for attempt in range(3):
        try:
            with urlopen(Request(url, data=data, headers=headers), timeout=22) as response:
                return response.read()
        except (URLError, TimeoutError) as error:
            if attempt == 2 or (
                isinstance(error, HTTPError) and error.code not in {429, 500, 502, 503, 504}
            ):
                raise
            delay = 1 << attempt
            retry_after = error.headers.get("Retry-After", "") if isinstance(error, HTTPError) else ""
            if retry_after.isdecimal():
                delay = max(delay, int(retry_after))
            if delay > 45:
                raise
            time.sleep(delay)


def download(cache, table, day):
    prefix = f"v1.0/btc/{table}/date={day}/"
    listing = ElementTree.fromstring(fetch(BUCKET + "/?list-type=2&prefix=" + quote(prefix)))
    items = []
    for entry in listing.findall("{*}Contents"):
        key = entry.findtext("{*}Key")
        if not key.startswith(prefix) or not key.endswith(".parquet"):
            continue
        path = cache / table / str(day) / Path(key).name
        size = int(entry.findtext("{*}Size"))
        if not path.is_file() or path.stat().st_size != size:
            data = fetch(BUCKET + "/" + quote(key))
            if len(data) != size:
                raise ValueError(f"Incomplete AWS object {key}")
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_suffix(".download")
            temporary.write_bytes(data)
            temporary.replace(path)
        items.append((table, str(path), key))
    if not items:
        raise ValueError(f"No Parquet files on AWS for {table} on {day}")
    print(f"AWS {table} {day} ready", flush=True)
    return items


def cache_partitions(cache, first, last):
    requests = [
        (table, first + timedelta(days=offset))
        for offset in range((last - first).days + 1)
        for table in ("blocks", "transactions")
    ]
    with ThreadPoolExecutor(max_workers=4) as pool:
        return [item for group in pool.map(lambda request: download(cache, *request), requests) for item in group]


def size_prefix(value):
    if value < 253:
        return bytes((value,))
    if value < 65536:
        return b"\xfd" + struct.pack("<H", value)
    return b"\xfe" + struct.pack("<I", value)


def serialize_coinbase(row, coinbase_script):
    version, lock_time, inputs, outputs = row
    if inputs is None:
        script = bytes.fromhex(coinbase_script)
        sequence = 0xFFFFFFFF
    else:
        if len(inputs) != 1:
            raise ValueError("A coinbase must have a single input")
        script = bytes.fromhex(inputs[0]["script_hex"])
        sequence = inputs[0]["sequence"]
    data = bytearray(struct.pack("<I", version & 0xFFFFFFFF))
    data += b"\x01" + bytes(32) + b"\xff\xff\xff\xff"
    data += size_prefix(len(script)) + script + struct.pack("<I", sequence)
    data += size_prefix(len(outputs))
    for index, output in enumerate(sorted(outputs, key=lambda item: item["index"])):
        if output["index"] != index:
            raise ValueError("A coinbase is missing an output index")
        script = bytes.fromhex(output["script_hex"])
        sats = round(output["value"] * 100_000_000)
        data += struct.pack("<Q", sats) + size_prefix(len(script)) + script
    data += struct.pack("<I", lock_time)
    return data.hex()


def load_period(start, end, files):
    import duckdb

    tables = {table: [path for name, path, _ in files if name == table] for table in ("blocks", "transactions")}
    with duckdb.connect() as db:
        rows = db.execute(
            """
            SELECT number, hash, version, previousblockhash, merkle_root,
                   epoch(timestamp)::BIGINT, bits, nonce, transaction_count, coinbase_param
            FROM read_parquet(?) WHERE number BETWEEN ? AND ? ORDER BY number
            """,
            [tables["blocks"], start, end],
        ).fetchall()
        blocks = [
            dict(height=height, hash=block_id, version=version, previousblockhash=parent or "0" * 64,
                 merkleroot=root, time=timestamp, bits=bits, nonce=nonce, nTx=count, tx=[], coinbaseScript=coinbase)
            for height, block_id, version, parent, root, timestamp, bits, nonce, count, coinbase in rows
        ]
        if [block["height"] for block in blocks] != list(range(start, end + 1)):
            raise ValueError("Missing or duplicate AWS block heights")
        ids = db.execute(
            """
            SELECT block_number, block_hash, index, txid
            FROM read_parquet(?) WHERE block_number BETWEEN ? AND ? ORDER BY block_number, index
            """,
            [tables["transactions"], start, end],
        ).fetchall()
        for height, block_id, index, txid in ids:
            block = blocks[height - start]
            if block_id != block["hash"] or index != len(block["tx"]):
                raise ValueError(f"Wrong block hash or transaction index at {height}:{index}")
            block["tx"].append(txid)
        coinbases = db.execute(
            """
            SELECT block_number, txid, version, lock_time, inputs, outputs
            FROM read_parquet(?) WHERE block_number BETWEEN ? AND ? AND is_coinbase
            ORDER BY block_number
            """,
            [tables["transactions"], start, end],
        ).fetchall()
    if [row[0] for row in coinbases] != list(range(start, end + 1)):
        raise ValueError("Missing or duplicate AWS coinbases")
    return blocks, [
        serialize_coinbase(row[2:], block["coinbaseScript"])
        for row, block in zip(coinbases, blocks, strict=True)
    ]
