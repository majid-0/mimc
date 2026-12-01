mimc: an NFC card library for Zephyr
====================================

A Zephyr/NCS NFC library (module ``mimc``) with the NFC model of the Flipper Zero firmware: read,
save, load and emulate cards. This site is built from the repository's Markdown and from the Doxygen comments of
the public headers (``scripts/build_docs.sh``; Read the Docs builds it from ``.readthedocs.yaml``).

.. toctree::
   :maxdepth: 2
   :caption: Using the stack

   getting_started
   BUILD_AND_TEST

.. toctree::
   :maxdepth: 2
   :caption: Design

   ARCHITECTURE
   NFC_STACK_MAPPING
   footprint

.. toctree::
   :maxdepth: 1
   :caption: Architecture from the code

   architecture/README
   architecture/modules
   architecture/run-context
   architecture/on-the-stack
   architecture/card-model
   architecture/keys
   architecture/classic
   architecture/ultralight-ntag
   architecture/desfire
   architecture/mf-plus
   architecture/ntag424
   architecture/isodep-type4
   architecture/emv
   architecture/aliro
   architecture/felica
   architecture/nfc-b
   architecture/nfc-v
   architecture/shell
   architecture/samples
   architecture/bench-tools
   architecture/testing
   architecture/decisions
   architecture/code-review

.. toctree::
   :maxdepth: 2
   :caption: Hardware tests
   :glob:

   hardware/*
   cards

.. toctree::
   :maxdepth: 2
   :caption: Reference

   api/index

Trademarks
----------

MIFARE, MIFARE Classic, MIFARE DESFire, MIFARE Plus and MIFARE Ultralight are registered
trademarks of NXP B.V. NTAG and ICODE are trademarks of NXP B.V. FeliCa is a registered trademark
or a trademark of Sony Group Corporation or its affiliates. EMV is a registered trademark of
EMVCo, LLC. Flipper Zero is a trademark of Flipper Devices Inc. Aliro is a trademark of the
Connectivity Standards Alliance. Zephyr is a trademark of The Linux Foundation. mimc is an
independent project, not affiliated with, sponsored or endorsed by any of them.
