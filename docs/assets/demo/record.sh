#!/bin/sh
# Records demo.gif from demo.tape. Nothing in it is staged: both runs are real.
set -e
cd "$(dirname "$0")"
start=$(date +%s)
vhs demo.tape
n=$(ls frames/frame-text-*.png | wc -l)
fps=${FPS:-40}
echo "$n frames in $(($(date +%s) - start)) s"
ffmpeg -v error -y -framerate "$fps" -i frames/frame-text-%05d.png -framerate "$fps" -i frames/frame-cursor-%05d.png \
  -filter_complex "[0][1]overlay,fps=12,scale=1000:-1:flags=lanczos,pad=iw+40:ih+40:20:20:color=0x101216,split[a][b];[a]palettegen=max_colors=48[p];[b][p]paletteuse=dither=none" demo.gif
rm -r frames
