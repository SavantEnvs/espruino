# Included after upstream's Makefile (make -f Makefile -f mayhem/printvars.mk print-cflags)
# to print the board's preprocessor flags for compiling the fuzz harness.
print-cflags:
	@echo $(DEFINES) $(INCLUDE)
