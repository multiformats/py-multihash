History
=======

.. towncrier release notes start

py-multihash v4.0.0 (2026-11-22)
--------------------------------

Breaking Changes
~~~~~~~~~~~~~~~~

- Hash name strings now match the upstream multicodec table: ``id`` is ``identity``,
  ``kangarootwelve`` is ``kt-128``, and Skein family names use lowercase ``skein*``
  (previously ``Skein*``). Callers that look up hashes by these string keys must update. (`#52 <https://github.com/multiformats/py-multihash/issues/52>`__)


Bugfixes
~~~~~~~~

- Fix :func:`~multihash.get_prefix` to decode both the hash-code and digest-length varints instead of assuming a two-byte prefix, so prefixes are correct for hash codes above ``0x7F`` (such as ``sha2-224`` and ``blake2b-*``). ``get_prefix`` now also raises ``TypeError`` when passed a non-``bytes`` value. (`#46 <https://github.com/multiformats/py-multihash/issues/46>`__)
- Fix broken format string in :func:`multihash.decode` that caused the ``TypeError`` raised for non-bytes input to display a literal ``{}`` instead of the actual type. The error message now correctly interpolates the offending type (e.g. ``"<class 'str'>"``). (`#47 <https://github.com/multiformats/py-multihash/issues/47>`__)
- Reject identity multihashes when a truncation ``length`` is provided that does not equal the input data length, matching go-multihash behavior. (`#50 <https://github.com/multiformats/py-multihash/issues/50>`__)


Features
~~~~~~~~

- Register legacy Keccak-224/256/384/512 hash implementations (optional ``pycryptodome`` dependency), distinct from NIST SHA-3. (`#48 <https://github.com/multiformats/py-multihash/issues/48>`__)
- Support variable-length BLAKE3 digests up to 128 bytes (default 32), matching go-multihash. (`#49 <https://github.com/multiformats/py-multihash/issues/49>`__)
- Add ``Visit``/``visit`` and ``ForEach``/``for_each`` methods to :class:`~multihash.MultihashSet` for go-multihash parity. (`#51 <https://github.com/multiformats/py-multihash/issues/51>`__)
- Synced supported multihash codes with the upstream multicodec ``table.csv`` (including
  ``kt-256`` and expanded ``Func`` coverage) and added a bidirectional spec compliance
  test against that table. (`#52 <https://github.com/multiformats/py-multihash/issues/52>`__)
- Add :meth:`FuncReg.register_variable_size` and :attr:`FuncReg.default_lengths` for variable-output hash registration (SHAKE now uses this path). (`#55 <https://github.com/multiformats/py-multihash/issues/55>`__)
- Add :func:`~multihash.cast` and :func:`~multihash.mh_from_bytes` for go-multihash ``Cast`` / ``MHFromBytes`` parity. (`#56 <https://github.com/multiformats/py-multihash/issues/56>`__)
- Add :class:`~multihash.MultihashReader` and :class:`~multihash.MultihashWriter` stream wrappers (``new_reader`` / ``new_writer``) matching go-multihash ``NewReader`` / ``NewWriter``. (`#57 <https://github.com/multiformats/py-multihash/issues/57>`__)


Internal Changes - for py-multihash Contributors
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

- Copied ``base58`` code directly into ``py-multihash`` to avoid dependency issues. (`#35 <https://github.com/multiformats/py-multihash/issues/35>`__)
- Removed unused legacy dependencies ``six`` and ``morphys`` from runtime dependencies. (`#36 <https://github.com/multiformats/py-multihash/issues/36>`__)


Miscellaneous Changes
~~~~~~~~~~~~~~~~~~~~~

- `#53 <https://github.com/multiformats/py-multihash/issues/53>`__, `#54 <https://github.com/multiformats/py-multihash/issues/54>`__, `#58 <https://github.com/multiformats/py-multihash/issues/58>`__, `#82 <https://github.com/multiformats/py-multihash/issues/82>`__, `#83 <https://github.com/multiformats/py-multihash/issues/83>`__, `#84 <https://github.com/multiformats/py-multihash/issues/84>`__


Removals
~~~~~~~~

- Remove the legacy ``pymultihash`` compatibility APIs, including the ``Multihash(func, digest)`` constructor. ``Multihash`` now requires the canonical ``(code, name, length, digest)`` arguments. (`#60 <https://github.com/multiformats/py-multihash/issues/60>`__)


py-multihash v3.0.0 (2025-12-17)
--------------------------------

Bugfixes
~~~~~~~~

- Added type annotations for ``Multihash`` namedtuple fields (``code``, ``name``, ``length``, ``digest``) to fix static type checker errors. (`#24 <https://github.com/multiformats/py-multihash/issues/24>`__)


Features
~~~~~~~~

- Added pymultihash-compatible APIs to enable py-libp2p migration from the archived pymultihash package. (`#19 <https://github.com/multiformats/py-multihash/issues/19>`__)
- Added streaming hash computation, truncation support, Go-compatible sum() function, SHAKE variable-length hash support, custom exception hierarchy, and additional hash functions (SHA2-224, SHA2-384) to achieve feature parity with other multihash implementations. Also added MultihashSet collection type and JSON serialization support (to_json/from_json) for Priority 3 features. (`#21 <https://github.com/multiformats/py-multihash/issues/21>`__)
- Added BLAKE3, MurmurHash3 (32-bit and 128-bit), and double-SHA-256 hash functions. (`#26 <https://github.com/multiformats/py-multihash/issues/26>`__)
- Add stream I/O methods ``Multihash.read()`` and ``Multihash.write()`` for reading and writing multihashes from/to binary streams. (`#30 <https://github.com/multiformats/py-multihash/issues/30>`__)


Internal Changes - for py-multihash Contributors
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

- Modernized project setup and infrastructure. Migrated from legacy setup.py/setup.cfg to modern pyproject.toml, replaced Travis CI with GitHub Actions, updated Python version support to 3.10-3.14, replaced flake8 with ruff, and added pre-commit hooks. This is an internal change that does not affect the public API. (`#17 <https://github.com/multiformats/py-multihash/issues/17>`__)


Miscellaneous Changes
~~~~~~~~~~~~~~~~~~~~~

- `#18 <https://github.com/multiformats/py-multihash/issues/18>`__


0.2.3 (2018-10-20)
------------------
* Fix issue with decoding breaking with app codes
* Fix issue with invalid varint decoding

0.1.0 (2018-10-19)
------------------

* First release on PyPI.
