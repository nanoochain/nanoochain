Nanoochain Core
=====================================

https://nanoochain.com

For an immediately usable, binary version of the Nanoochain Core software, see
https://nanoochain.com/download/.

What is Nanoochain Core?
---------------------

Nanoochain Core connects to the Nanoochain peer-to-peer network to download and fully
validate blocks and transactions. It also includes a wallet and graphical user
interface, which can be optionally built.

Nanoochain is a fast, secure, and efficient cryptocurrency built on proven Bitcoin
technology with the following improvements:
- 2.5 minute block times (4x faster than Bitcoin)
- Lower transaction fees
- Enhanced scalability
- Modern wallet features

Further information about Nanoochain Core is available in the [doc folder](/doc).

License
-------

Nanoochain Core is released under the terms of the MIT license. See [COPYING](COPYING) for more
information or see https://opensource.org/license/MIT.

Development Process
-------------------

The `master` branch is regularly built (see `doc/build-*.md` for instructions) and tested, but it is not guaranteed to be
completely stable. Tags are created regularly from release branches to indicate new official, stable release versions of Nanoochain Core.

Development of Nanoochain Core follows modern software development practices with continuous integration and thorough testing.

The contribution workflow is described in [CONTRIBUTING.md](CONTRIBUTING.md)
and useful hints for developers can be found in [doc/developer-notes.md](doc/developer-notes.md).

Testing
-------

Testing and code review is the bottleneck for development; we get more pull
requests than we can review and test on short notice. Please be patient and help out by testing
other people's pull requests, and remember this is a security-critical project where any mistake might cost people
lots of money.

### Automated Testing

Developers are strongly encouraged to write [unit tests](src/test/README.md) for new code, and to
submit new unit tests for old code. Unit tests can be compiled and run
(assuming they weren't disabled during the generation of the build system) with: `ctest`. Further details on running
and extending unit tests can be found in [/src/test/README.md](/src/test/README.md).

There are also [regression and integration tests](/test), written
in Python.
These tests can be run (if the [test dependencies](/test) are installed) with: `build/test/functional/test_runner.py`
(assuming `build` is your build directory).

The CI (Continuous Integration) systems make sure that every pull request is tested on Windows, Linux, and macOS.
The CI must pass on all commits before merge to avoid unrelated CI failures on new pull requests.

### Manual Quality Assurance (QA) Testing

Changes should be tested by somebody other than the developer who wrote the
code. This is especially important for large or high-risk changes. It is useful
to add a test plan to the pull request description if testing the changes is
not straightforward.

Translations
------------

Nanoochain Core supports multiple languages. Translation contributions are welcome and can be submitted through our translation platform.

For more information about the translation process, see [doc/translation_process.md](doc/translation_process.md).
