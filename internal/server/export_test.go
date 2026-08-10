package server

// ResponsesToChat is an export shim that exposes the private responsesToChat
// function for fuzz testing. It is only compiled into test binaries.
var ResponsesToChat = responsesToChat

// PickBudget exposes the private pickBudget function for unit testing.
var PickBudget = pickBudget
