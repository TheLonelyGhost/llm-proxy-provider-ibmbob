package server

// ResponsesToChat is an export shim that exposes the private responsesToChat
// function for fuzz testing. It is only compiled into test binaries.
var ResponsesToChat = responsesToChat
