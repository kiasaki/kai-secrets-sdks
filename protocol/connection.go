package protocol

import (
	"errors"
	"strings"
)

// DefaultAPIURL is the hosted kai secrets API. It moved here from
// https://myst.kiasaki.com when the service was renamed; the wire format did
// not move with it.
const DefaultAPIURL = "https://secrets.kai.cafe"

const DefaultBackupURL = "https://mystsecrets.s3.us-east-1.amazonaws.com"

var ErrDSN = errors.New("invalid Myst DSN: expected application:environment:base64-key")

// Connection is parsed locally. Only Application and Environment belong in HTTP
// requests; Key and the original DSN must never be transmitted or logged.
type Connection struct{ Application, Environment, Key string }

func ParseDSN(dsn string) (Connection, error) {
	if len(dsn) > 174 {
		return Connection{}, ErrDSN
	}
	parts := strings.Split(dsn, ":")
	if len(parts) != 3 || !Identifier.MatchString(parts[0]) || !Identifier.MatchString(parts[1]) {
		return Connection{}, ErrDSN
	}
	if _, err := Key(parts[2]); err != nil {
		return Connection{}, ErrDSN
	}
	return Connection{Application: parts[0], Environment: parts[1], Key: parts[2]}, nil
}

func DSN(application, environment, key string) (string, error) {
	dsn := application + ":" + environment + ":" + key
	if _, err := ParseDSN(dsn); err != nil {
		return "", err
	}
	return dsn, nil
}
