# Top-level ESP-IDF project file for the PS Portal jailbreak device.
#
# Build with tools/build_and_flash.py (recommended) or manually:
#   . $IDF_PATH/export.sh
#   idf.py -C esp32-psportal set-target esp32
#   python3 tools/make_certs.py && python3 tools/make_web_content.py
#   idf.py -C esp32-psportal build flash

cmake_minimum_required(VERSION 3.16)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)

project(esp32_psportal)