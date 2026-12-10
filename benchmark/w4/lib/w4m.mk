# W4m: one operation of the engine, run inside GNU make (benchmark/w4/lib/w4m-io.c).
# make is a registered writer, so RegenFS can admit what the loaded engine writes.
load /opt/w4/w4m.so
$(w4m $(W4M))
.PHONY: all
all: ;
