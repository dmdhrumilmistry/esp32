cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
# cJSON recurses per nesting level and allows 1000 by default: a request or relay message full of "["
# would overflow the task's stack, before any login check. Real messages nest only a few levels.
idf_build_set_property(COMPILE_DEFINITIONS "CJSON_NESTING_LIMIT=16" APPEND)
project(p2ptun)
