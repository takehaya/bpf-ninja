# Update a set during a capture

The [isolated capture recipe](capture-recipes.md) uses a dedicated map keyed by the ICMP type and changes the condition in the middle of one capture.
It needs root privileges, a mounted bpffs and permission to write the pin.
Below, `$PIN` is the pin the script prepares and `$BINARY` is the built binary.

## Create the set and capture

```sh
"$BINARY" set create "$PIN" --key 'type:u8'
"$BINARY" set add "$PIN" type=8 tag=7
"$BINARY" set schema "$PIN"
"$BINARY" set list "$PIN"
```

The capture starts with `--set "types=$PIN" 'eth/ipv4/icmp[type in @types]'`.
After the startup message, the script sends 3 echo requests.
It then deletes the entry and sends 3 more, adds the same key again and sends another 3.
The final pcap and the summary count 6 packets.

```sh
"$BINARY" set del "$PIN" type=8
"$BINARY" set add "$PIN" type=8 tag=7
```

`set list` shows the current contents of the map.
Check in the pcap whether packets matched the filter.

## Finish per tag

Another case uses `--split-by-tag --finalize-on-del`, sends 3 packets and then runs `set del`.
The script waits, with a time limit, for the merged file of tag=7 to appear in a new output directory.
The appearance of this file is the completion signal.
Elapsed time or the presence of live shards alone does not count as completion.
A tag that has been finalized is not reused in the same capture.

## Change the capacity and finish

- Before you run `set resize`, stop the capture and the writers that update the map.
- Replacing the pin does not change an existing capture, which keeps referring to the old map. Attach again to use the new map.
- Deleting entries and unpinning are separate operations.
- After stopping the capture, the script removes only the pins it created. It does not delete shared maps.

You can check the whole run, the expected counts, the stop and the cleanup with the following commands.
The script also tries `--cbpf`, which uses libpcap to compile tcpdump syntax, so build with libpcap. This needs a C compiler and the libpcap development package.

```sh
make build-libpcap
sudo bash scripts/test/docs-capture.sh
```

For composite keys, IPv6 keys and caps, see the [set guide](../cli/sets.md) and the [output guide](../cli/output.md).
A cap is shared per tag, and each entry's state stays in the pinned map. Check the state with `set list` before you reuse the pinned map or key.
