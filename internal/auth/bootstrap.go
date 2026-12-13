package auth

import "errors"

var ErrInvalidCredentials = errors.New("invalid credentials")
var ErrUnsupported = errors.New("authentication backend unsupported on this host")
