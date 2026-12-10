# IPv6 rejection wire fixtures

`generate.py` independently builds two synthetic input/output pairs using Python
`socket` and `struct`, including one's-complement IPv6 pseudo-header checksums.
They are not claimed to be Wireshark captures. Rust tests compare the entire
generated output against `rejections.json`; pump tests additionally verify the
Darwin AF_INET6 header on an isolated Unix datagram socket pair.

References: [RFC 4443](https://www.rfc-editor.org/rfc/rfc4443.html) sections 2.3,
2.4 and 3.1; [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html) section 3.5.2.
No packets are captured and no host network settings are changed by generation.
