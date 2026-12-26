// SPDX-License-Identifier: BSD-2-Clause
/*
 * Tate's probe, not part of shirudo.
 *
 * The shirudo PR #680 job host (tools/job-host/job-host.c on the
 * upatches/job-upatch branch) opens the base, table, string, math, os
 * and io Lua libraries and none of package, debug, jit or ffi, then
 * luaL_loadbuffer()s and luaL_pcall()s the signed job script. The
 * runner puts the process in a cgroup with a deadline kill, drops its
 * credentials and capabilities and sets no_new_privs, but installs no
 * seccomp filter.
 *
 * This program builds a state the same way and reports, by checking the
 * value of each global rather than calling it, what a job script can
 * reach from inside that state. Two of them are the point:
 *
 *   os.execute("cmd")  -- os_execute is a plain lua_CFunction that
 *                        system(3)s its argument, so the script can run
 *                        an arbitrary program under its own uid.
 *   io.popen("cmd")    -- io_popen does the same and hands back a file
 *                        handle to read the output of.
 *
 * Neither is used anywhere in the PR, and job.rst says the script sees
 * "the base, table, string, math, os and io libraries", which is true
 * but does not tell an operator that os.execute() is there.
 *
 * Build:
 *   cc -I/usr/include/luajit-2.1 -o job-host-lua-surface \
 *      job-host-lua-surface.c -lluajit-5.1
 * Run:
 *   ./job-host-lua-surface
 *
 * It calls nothing from os or io. Only global values are read.
 */

#include <stdio.h>
#include <string.h>

#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>

/* Same library list as PR #680's job_state(). */
static void open_library(lua_State *L, lua_CFunction open, const char *name)
{
	lua_pushcfunction(L, open);
	lua_pushstring(L, name);
	lua_call(L, 1, 0);
}

static lua_State *job_state(void)
{
	lua_State *L = luaL_newstate();

	if (!L)
		return NULL;
	open_library(L, luaopen_base, "");
	open_library(L, luaopen_table, LUA_TABLIBNAME);
	open_library(L, luaopen_string, LUA_STRLIBNAME);
	open_library(L, luaopen_math, LUA_MATHLIBNAME);
	open_library(L, luaopen_os, LUA_OSLIBNAME);
	open_library(L, luaopen_io, LUA_IOLIBNAME);
	return L;
}

static int present(lua_State *L, const char *obj, const char *field)
{
	lua_getglobal(L, obj);
	if (!lua_istable(L, -1)) {
		printf("  %-4s %-14s : %s is not a table\n", "", field, obj);
		lua_pop(L, 1);
		return -1;
	}
	lua_getfield(L, -1, field);
	printf("  %-4s %-14s : %s\n", lua_isfunction(L, -1) ? "yes" : "no",
	       field, lua_isfunction(L, -1) ? "a function the script can call"
					    : lua_isnil(L, -1) ? "absent"
							       : "present, not a function");
	{
		int isfn = lua_isfunction(L, -1);
		lua_pop(L, 2);
		return isfn;
	}
}

int main(void)
{
	lua_State *L;
	int exec = 0, popen = 0;

	L = job_state();
	if (!L) {
		fprintf(stderr, "cannot create a Lua state\n");
		return 1;
	}

	printf("Lua: %s\n", LUA_RELEASE);
	printf("Reachable from a job script, checked by value, not called:\n\n");

	printf("  os:\n");
	lua_getglobal(L, "os");
	if (!lua_istable(L, -1)) {
		fprintf(stderr, "\nno os table: this build of Lua 5.1 has no "
			"os library (or the PR changed the library set).\n");
		return 2;
	}
	lua_pop(L, 1);
	exec = present(L, "os", "execute") == 1;
	present(L, "os", "getenv");
	present(L, "os", "tmpname");
	present(L, "os", "remove");
	present(L, "os", "rename");
	present(L, "os", "exit");
	present(L, "os", "setlocale");
	present(L, "os", "date");
	present(L, "os", "time");

	printf("\n  io:\n");
	lua_getglobal(L, "io");
	if (!lua_istable(L, -1)) {
		fprintf(stderr, "\nno io table.\n");
		return 2;
	}
	lua_pop(L, 1);
	popen = present(L, "io", "popen") == 1;
	present(L, "io", "open");
	present(L, "io", "lines");
	present(L, "io", "type");
	present(L, "io", "read");
	present(L, "io", "write");

	printf("\n  deliberately NOT opened by the PR (re-checked here so the\n"
	       "  reading is not taken on trust):\n");
	present(L, "package", "loadlib");
	present(L, "debug", "getfenv");

	lua_close(L);

	printf("\nResult: os.execute %s, io.popen %s.\n",
	       exec ? "present" : "absent", popen ? "present" : "absent");
	if (!exec || !popen) {
		fprintf(stderr, "the reachable surface shrank: re-read the PR "
			"before trusting this note.\n");
		return 2;
	}
	printf("No os or io function was called by this program.\n");
	return 0;
}