/*
 * libFuzzer harness for the Espruino JavaScript interpreter (BOARD=LINUX).
 *
 * One source, compiled once per target with -DFUZZ_MODE=<n>. Every mode drives
 * Espruino through its public JS API:
 *   FUZZ_EVAL        the input is JavaScript source, evaluated with jspEvaluate
 *                    (lexer, parser, every builtin); an uncaught exception is
 *                    printed with its stack trace and line marker, as the CLI does.
 *   FUZZ_PRETOKENISE the input is a function body evaluated with E.setFlags({pretokenise:1})
 *                    so the pretokenised-lexer paths run; the function is printed and called.
 *   FUZZ_REPL        the input is the byte stream arriving on the console (USB serial), as
 *                    `espruino` with no script reads stdin: line editing, escape sequences,
 *                    control chars and the binary packet protocol (EVAL/EVENT/FILE_SEND/DATA/
 *                    FILE_RECV, README_Protocol.md) are handled by jsiLoop. The bytes are pushed
 *                    into the IO event queue in chunks, with jsiLoop run in between, then
 *                    jsiLoop runs while events are still queued (each idle jsiLoop sleeps at
 *                    most 50 ms on Linux, so this stays bounded).
 *   all other modes  the input bytes become the JS string variable `d` and a fixed script
 *                    hands it to one builtin parser (JSON, RegExp, Graphics images/fonts,
 *                    heatshrink, Storage, TensorFlow, typed/binary builtins).
 *                    These calls are left out of the focused scripts because they fail on
 *                    (almost) every input through an upstream bug, which would stop those
 *                    targets from exploring anything else; FUZZ_EVAL still reaches both:
 *                    g.drawImages() with an invalid image hits a lock-count assert
 *                    (jswrap_graphics.c, jsvUnLock) and heatshrink.decompress() of an empty
 *                    ArrayBuffer reads an uninitialised bool (jsvariterator.c:783).
 *                    Likewise atob() is left out of FUZZ_BUILTINS: atob("=") never returns.
 *
 * Per-input state: the JS variable pool and interpreter (jsvInit/jsiInit ... jsiKill/jsvKill)
 * are created and destroyed per input; the fake flash file `espruino.flash` is deleted before
 * every input (FUZZ_STORAGE instead writes the input there). The Linux port hardcodes that
 * file relative to the cwd, so each process runs its inputs inside its own directory
 * `espruino-fuzz-<pid>` (under the writable cwd, else /tmp): fuzzer processes sharing a cwd
 * (parallel workers, several targets) would otherwise read each other's flash, including
 * boot code that jsiInit runs. The cwd is switched only while an input runs, so libFuzzer's
 * own corpus/artifact paths are unaffected.
 * The hardware layer (jshInit: terminal mode + console/IO thread) is initialised once and
 * kept: it holds no JS state. stdin is replaced by the read end of a pipe nobody writes to, so
 * the console thread never feeds host input into the interpreter. (Not /dev/null: it always
 * polls readable, and on EOF the Linux getch() returns an uninitialised byte, so the thread
 * pushed random console chars, and a stray 0x04 (Ctrl-D) made it call exit(0).)
 *
 * Interpreter flags (the global jsFlags, which E.setFlags changes and jsvKill/jsvInit don't
 * touch) are reset to JSF_NONE before every input, so e.g. onErrorSave set by one input
 * can't change how the next one runs.
 * FUZZ_REPL: the Linux CLI quits (exit(0)) on a second Ctrl-C on an empty line within 5 s
 * (jsiLoop, #ifndef EMBEDDED). That is the desktop "Ctrl-C twice to quit" feature, so the
 * harness re-arms jsiTimeSinceCtrlC to "long ago" before every jsiLoop, as jsiInit does; the
 * Ctrl-C handling itself (interrupt, clear the line, "Press Ctrl-C again") still runs.
 * Asserts: on Linux jsAssertFail() ends in exit(1) (src/jsutils.c), which libFuzzer reports as
 * an uncategorised "fuzz target exited" with the stack lost. An on_exit() handler installed on the
 * first input turns a non-zero exit while an input runs into abort(), so the assert
 * keeps its stack. Exit status 0 (no failure) is left alone, and with E.reboot blacklisted
 * the assert is the only exit(non-zero) path left in the fuzz build.
 *
 * Host primitives that are by design unsafe (peek/poke, E.nativeCall, E.memoryArea,
 * E.reboot -> exit(), the fs/File host filesystem and sockets) are removed from the fuzz
 * build at wrapper-generation time with the upstream BLACKLIST mechanism
 * (mayhem/fuzz_blacklist.json), so fuzzed scripts can't reach them.
 */
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "jsutils.h"
#include "jsvar.h"
#include "jsparse.h"
#include "jsinteractive.h"
#include "jshardware.h"
#include "jswrapper.h"
#include "jsflags.h"
#include "jsdevices.h"

#define FUZZ_EVAL 1
#define FUZZ_JSON 2
#define FUZZ_REGEXP 3
#define FUZZ_IMAGE 4
#define FUZZ_FONT 5
#define FUZZ_HEATSHRINK 6
#define FUZZ_STORAGE 7
#define FUZZ_TENSORFLOW 8
#define FUZZ_PRETOKENISE 9
#define FUZZ_BUILTINS 10
#define FUZZ_REPL 11

#ifndef JSVAR_CACHE_SIZE
#define JSVAR_CACHE_SIZE 0 /* as targets/linux/main.c: resizable variable pool */
#endif

#ifndef FUZZ_MODE
#error "define FUZZ_MODE"
#endif

#if FUZZ_MODE == FUZZ_TENSORFLOW
int fuzz_tflite_model_ok(const uint8_t *data, size_t size); /* tflite_verify.cc */
#endif

void *STACK_BASE;
static int orig_cwd = -1, work_cwd = -1;
static volatile int in_input;
extern uint32_t jsiTimeSinceCtrlC; /* src/jsinteractive.c, not in a header */

/* exit(non-zero) inside an input == jsAssertFail on Linux: abort so the crash keeps its stack. */
static void abort_on_failed_exit(int status, void *arg) {
  (void)arg;
  if (in_input && status != 0) abort();
}

static void make_work_dir(void) {
  char name[64];
  snprintf(name, sizeof(name), "espruino-fuzz-%ld", (long)getpid());
  orig_cwd = open(".", O_RDONLY | O_DIRECTORY);
  if (mkdir(name, 0700) != 0) {
    snprintf(name, sizeof(name), "/tmp/espruino-fuzz-%ld", (long)getpid());
    mkdir(name, 0700);
  }
  work_cwd = open(name, O_RDONLY | O_DIRECTORY);
} /* used by jsuGetFreeStack on Linux; main.c normally sets it */

static const char *fuzz_script(void) {
  switch (FUZZ_MODE) {
  case FUZZ_JSON:
    return "var o;try{o=JSON.parse(d);}catch(e){}"
           "try{JSON.stringify(o);JSON.stringify(o,null,2);E.toJS(o);}catch(e){}"
           "try{JSON.parse(JSON.stringify(d));}catch(e){}";
  case FUZZ_REGEXP:
    return "var i=d.indexOf('\\n');var p=i<0?d:d.substr(0,i),s=i<0?'':d.substr(i+1);var r;"
           "try{r=new RegExp(p,'g');}catch(e){}"
           "if(r){try{r.exec(s);r.exec(s);}catch(e){}"
           "try{s.replace(r,'$1x');}catch(e){}"
           "try{s.split(p);}catch(e){}"
           "try{s.match(r);}catch(e){}"
           "try{new RegExp(p,'i').test(s);}catch(e){}}";
  case FUZZ_IMAGE:
    return "var b=d.length?d.charCodeAt(0):0;var bpp=[1,2,4,8,16,24,32][b%7];var im=d.substr(1);"
           "var g=Graphics.createArrayBuffer(32,32,bpp);"
           "try{g.imageMetrics(im);}catch(e){}"
           "try{g.drawImage(im,1,1);}catch(e){}"
           "try{g.drawImage(im,5,5,{scale:1.5,rotate:0.3,frame:1});}catch(e){}"
           "try{g.asBMP();}catch(e){}try{g.asImage('string');}catch(e){}";
  case FUZZ_FONT:
    return "var n=d.indexOf('\\0');var f=n<0?d:d.substr(0,n),t=n<0?'Hello World':d.substr(n+1);"
           "var g=Graphics.createArrayBuffer(64,32,8);"
           "try{g.setFontPBF(f);g.drawString(t,0,0);g.stringMetrics(t);g.wrapString(t,20);}catch(e){}"
           "try{g.setFontCustom(f,32,8,8);g.drawString(t,0,0);g.stringMetrics(t);g.wrapString(t,20);}catch(e){}"
           "try{g.setFontCustom(f,32,t,8);g.drawString('Hi',0,0);}catch(e){}";
  case FUZZ_HEATSHRINK:
    return "var h=require('heatshrink');"
           "try{h.decompress(d);}catch(e){}"
           "try{h.compress(d);}catch(e){}"
           "try{h.decompress(E.toString(d,d));}catch(e){}";
  case FUZZ_STORAGE:
    return "var S=require('Storage');"
           "try{S.getStats();}catch(e){}"
           "try{S.list().forEach(function(f){S.read(f);S.readArrayBuffer(f);});}catch(e){}"
           "try{S.list(undefined,{sf:true});}catch(e){}"
           "try{S.readJSON('a',1);}catch(e){}"
           "try{var f=S.open('a','r');f.readLine();f.read(10);}catch(e){}"
           "try{S.write('x','hello');S.erase('a');}catch(e){}"
           "try{S.compact();}catch(e){}"
           "try{S.list();}catch(e){}";
  case FUZZ_TENSORFLOW:
    return "try{var tf=require('tensorflow').create(2048,d);"
           "tf.getInput().fill(1);tf.invoke();tf.getOutput();}catch(e){}";
  case FUZZ_PRETOKENISE:
    return "E.setFlags({pretokenise:1});"
           "try{var f=eval('(function(){'+d+'})');''+f;f();}catch(e){''+e;}";
  case FUZZ_BUILTINS:
    return "try{btoa(d);}catch(e){}"
           "try{Date.parse(d);new Date(d).toString();}catch(e){}"
           "try{parseFloat(d);parseInt(d);parseInt(d,16);Number(d);}catch(e){}"
           "try{E.decodeUTF8(d);}catch(e){}try{E.asUTF8(d).length;E.isUTF8(d);}catch(e){}"
           "try{E.toJS(d);E.toString(d);E.toUint8Array(d);}catch(e){}"
           "try{var a=E.toArrayBuffer(d);var v=new DataView(a);v.getFloat64(0);v.getInt32(1);}catch(e){}"
           "try{E.CRC32(d);}catch(e){}try{d.padStart(40,d.substr(0,2));d.padEnd(40,d.substr(2,1));}catch(e){}"
           "try{encodeURIComponent(d);decodeURIComponent(d);}catch(e){}"
           "try{(+d).toString(16);(+d).toFixed(5);}catch(e){}"
           "try{d.toUpperCase();d.toLowerCase();d.split('');d.trim();}catch(e){}";
  default:
    return 0;
  }
}

static void print_exception(void) {
  bool hasException = (execInfo.execute & EXEC_EXCEPTION) != 0;
  JsVar *exception = jspGetException();
  if (hasException) {
    jsiConsolePrintf("Uncaught %v\n", exception);
    if (jsvIsObject(exception)) {
      JsVar *stackTrace = jsvObjectGetChildIfExists(exception, "stack");
      if (stackTrace) {
        jsiConsolePrintStringVar(stackTrace);
        jsvUnLock(stackTrace);
      }
    }
  }
  jsvUnLock(exception);
  if (jspIsInterrupted())
    jspSetInterrupted(false);
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  static int never_written[2]; /* write end stays open for the process lifetime: no EOF */
  if (pipe(never_written) == 0) {
    dup2(never_written[0], 0);
    close(never_written[0]);
  }
  make_work_dir();
  if (work_cwd >= 0) fchdir(work_cwd);
  jshInit();
  jswHWInit();
  if (orig_cwd >= 0) fchdir(orig_cwd);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  int stackMarker;
  STACK_BASE = (void *)&stackMarker;
  static int exit_hook;
  if (!exit_hook) {
    /* Registered on the first input, not in LLVMFuzzerInitialize: exit handlers run in reverse
     * order, and libFuzzer's own "fuzz target exited" handler (which _Exit()s) is registered
     * after LLVMFuzzerInitialize, so ours must come later to run first. */
    on_exit(abort_on_failed_exit, NULL);
    exit_hook = 1;
  }
  if (work_cwd >= 0) fchdir(work_cwd);
  in_input = 1;

  unlink("espruino.flash");
#if FUZZ_MODE == FUZZ_STORAGE
  {
    int fd = open("espruino.flash", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
      size_t off = 0;
      while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0) break;
        off += (size_t)w;
      }
      close(fd);
    }
  }
#endif

  jsFlags = JSF_NONE; /* E.setFlags state must not leak from one input into the next */
  jsvInit(JSVAR_CACHE_SIZE);
  jsiInit(false /* don't autoload saved code */);

#if FUZZ_MODE == FUZZ_REPL
  {
    size_t off = 0;
    unsigned int loops = 0;
    while (off < size && loops < 100000) {
      while (off < size && jshGetEventsUsed() < IOBUFFERMASK / 4) {
        unsigned int n = (unsigned int)((size - off) < 16 ? (size - off) : 16);
        jshPushIOCharEvents(EV_USBSERIAL, (const char *)data + off, n);
        off += n;
      }
      jsiTimeSinceCtrlC = 0xFFFFFFFF; /* never the CLI's Ctrl-C-twice exit(0) */
      jsiLoop();
      loops++;
    }
    for (int i = 0; i < 64 && jshHasEvents(); i++) {
      jsiTimeSinceCtrlC = 0xFFFFFFFF;
      jsiLoop();
    }
    while (jshHasEvents()) jshPopIOEvent(NULL, NULL); /* drop leftovers before jsiKill */
  }
#elif FUZZ_MODE == FUZZ_EVAL
  char *src = (char *)malloc(size + 1);
  if (src) {
    memcpy(src, data, size);
    src[size] = 0;
    jsvUnLock(jspEvaluate(src, false));
    print_exception();
    free(src);
  }
#else
  {
#if FUZZ_MODE == FUZZ_TENSORFLOW
    if (!fuzz_tflite_model_ok(data, size)) goto done; /* see mayhem/harnesses/tflite_verify.cc */
#endif
    JsVar *d = jsvNewStringOfLength((unsigned int)size, (const char *)data);
    if (d) {
      jsvObjectSetChildAndUnLock(execInfo.root, "d", d);
      jsvUnLock(jspEvaluate(fuzz_script(), false));
      print_exception();
    }
  }
#endif
#if FUZZ_MODE == FUZZ_TENSORFLOW
done:
#endif
  jsiKill();
  jsvKill();
  in_input = 0;
  if (orig_cwd >= 0) fchdir(orig_cwd);
  return 0;
}
