# The stories behind the icons and mascot

<div class="icon-story" id="what-is-aubergine-fishing-for">
<img src="../../docs/icons/mascot/bpf-ninja-mascot-transparent-512.png" width="208" alt="Aubergine, an eggplant holding a fishing rod">
<div id="aubergines-fishing-rod">

## The mascot and the fishing rod

The eggplant on the [home page](README.md) is called Aubergine.
The purple body and green stem make the eggplant easy to recognize even on a small sticker.

Look at the end of the fishing line and you'll find two hooks.
The white hook catches a packet.
The blue hook catches the program state at that instant, such as the value the program read from an eBPF Map while processing the packet.
One line with two hooks shows how bpf-ninja observes both at the same point.

<div class="sinker-note">
<img src="../../docs/icons/mascot/nasu-gata.svg" width="60" height="100" alt="A fishing weight with a narrow neck and a rounded base hanging from a line">
<div>

Japanese anglers call this little weight a *nasu-gata* sinker. The name means "eggplant-shaped."

That eggplant hangs from the line. Ours holds the rod.

</div>
</div>

</div>
</div>

<div class="icon-story" id="two-more-hooks-in-the-bpf-ninja-logo">
<span class="ninja-mark" aria-hidden="true"></span>
<div>

## The two hooks in the bpf-ninja logo

When we capture a packet, we also want to see the state of the program at the moment it processes that packet.
The two hooks in the bpf-ninja logo express that idea.

The left hook represents the packet and the right hook represents program state.
The blue diamond where they meet is the [observer](inject-observers.md) that reads both.

The little hole at the top left is where the fishing line goes.
Trace the hook to its tip and you'll find a barb pointing inward.
Rotate the hook 180 degrees and it fits over the teal one on the right.

</div>
</div>

<div class="icon-story" id="a-japanese-sweet-inspired-kunais-colors">
<span class="kunai-mark" aria-hidden="true"></span>
<div id="what-does-kunai-pierce">

## Kunai's blade and three layers of headers

The three layers in the [Kunai](dsl-introduction.md) icon represent packet headers.
In `eth/ipv4/tcp`, for example, those headers are Ethernet, IPv4 and TCP, from the outside in.
The narrow diamond that passes through them represents the filter checking conditions from the outermost header inward.
Its outline echoes the blade of a kunai, the tool that gave the language its name.

The colors come from *hishi mochi*, a diamond-shaped rice cake displayed for the Japanese Doll Festival.
The layers are pink, white and green from top to bottom.
The icon gives the white layer a blue tint so the white diamond stands out on dark backgrounds.

</div>
</div>

[Choose a logo or mascot image (in Japanese)](../icons/README.md)
