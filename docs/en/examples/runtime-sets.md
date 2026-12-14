# Update a set during a capture

Use a map keyed by ICMP type to change which packets match while the capture runs.
You need root privileges, a mounted bpffs and an unused pin path.
Replace `eth0` with a test interface that has no XDP program attached.
The [automated checks](netns-capture.md) run both examples in isolated namespaces.

## Create the set and capture

In Terminal 1, create the set, add an entry, and start the capture.

```sh
# Terminal 1: create the set and start the capture
PIN=/sys/fs/bpf/types
sudo bpf-ninja set create "$PIN" --key 'type:u8'
sudo bpf-ninja set add "$PIN" type=8 tag=7
sudo bpf-ninja set schema "$PIN"
sudo bpf-ninja set list "$PIN"

sudo bpf-ninja --mode xdp -i eth0 --set "types=$PIN" -w set.pcapng 'eth/ipv4/icmp[type in @types]'
```

After `capturing (...)...` appears, send 3 echo requests.
Then in Terminal 2, delete the entry, send 3 more, add the same key again, and send another 3.
The final pcap and the summary report 6 packets.

```sh
# Terminal 2: delete and re-add the entry while packets flow
PIN=/sys/fs/bpf/types
sudo bpf-ninja set del "$PIN" type=8
sudo bpf-ninja set add "$PIN" type=8 tag=7
```

`set list` shows the map's current contents.
Check the pcap to confirm that packets matched the filter.

## Finish per tag

With `--split-by-tag --finalize-on-del`, deleting an entry signals bpf-ninja to finish the merged file for that tag.
Start the capture in Terminal 1 and send 3 echo requests.

```sh
# Terminal 1: capture with per-tag splitting and finalize on delete
PIN=/sys/fs/bpf/types
sudo bpf-ninja --mode xdp -i eth0 --set "types=$PIN" --split-by-tag --finalize-on-del -w tag.pcap 'eth/ipv4/icmp[type in @types]'
```

Then in Terminal 2, delete the entry, wait within a time limit for the merged file `tag.7.pcap` to appear, and read it.

```sh
# Terminal 2: delete the entry, wait for tag.7.pcap, and read it
PIN=/sys/fs/bpf/types
sudo bpf-ninja set del "$PIN" type=8
timeout 15s sh -c 'until [ -f tag.7.pcap ]; do sleep 0.1; done'
tcpdump -n -r tag.7.pcap
```

The appearance of that file is the completion signal.
Elapsed time alone, or live shards alone, does not count as completion.
A finalized tag is not reused within the same capture.

## Change the capacity and finish

- Before you run `set resize`, stop the capture and any writers that update the map.
- Replacing the pin leaves an existing capture unchanged, and it keeps referring to the old map. Attach again to use the new map.
- Deleting entries and unpinning are separate operations.
- After the capture stops, remove only the pins you created with `rm -- "$PIN"`. Do not delete shared maps.

`scripts/test/docs-capture.sh` automates both scenarios above (live updates and finishing per tag) in temporary network namespaces and checks the expected counts, stop, and cleanup.
Build with libpcap, since the script also tries `--cbpf`, which uses libpcap to compile tcpdump syntax. That needs a C compiler and the libpcap development package.

```sh
make build-libpcap
sudo bash scripts/test/docs-capture.sh
```

For composite keys, IPv6 keys, and caps, see the [set guide](../cli/sets.md) and the [output guide](../cli/output.md).
A cap is shared per tag, and each entry's state stays in the pinned map. Check the state with `set list` before you reuse the pinned map or key.
