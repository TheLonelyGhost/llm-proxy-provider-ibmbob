package extract

// AESCBCDecrypt is an export shim that exposes the private aesCBCDecrypt
// function for fuzz testing. It is only compiled into test binaries.
var AESCBCDecrypt = aesCBCDecrypt
