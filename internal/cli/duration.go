package cli

import (
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
)

// longDuration is the value of a flag that is usually a number of days: "90d", "1d12h", or what time.ParseDuration
// reads, whose longest unit is the hour.
type longDuration time.Duration

const oneDay = 24 * time.Hour

var errLongDuration = errors.New("use a number of days or hours, such as 90d or 2160h")

func newLongDuration(p *time.Duration, value time.Duration) *longDuration {
	*p = value
	return (*longDuration)(p)
}

// Set implements pflag.Value. It refuses a negative duration: a token that expires in -1h would be one that never does.
func (d *longDuration) Set(s string) error {
	var v time.Duration
	days, rest, ok := strings.Cut(s, "d")
	if ok {
		n, err := strconv.ParseUint(days, 10, 64)
		if err != nil || n > uint64(math.MaxInt64/oneDay) {
			return errLongDuration
		}
		v = time.Duration(n) * oneDay
	} else {
		rest = s
	}
	if !ok || rest != "" { // the hours of "1d12h"
		h, err := time.ParseDuration(rest)
		if err != nil || h < 0 || h > math.MaxInt64-v {
			return errLongDuration
		}
		v += h
	}
	*d = longDuration(v)
	return nil
}

// String implements pflag.Value: days when it is a whole number of them, and "0" for none, which pflag does not show as
// a default.
func (d *longDuration) String() string {
	v := time.Duration(*d)
	switch {
	case v == 0:
		return "0"
	case v%oneDay == 0:
		return strconv.FormatInt(int64(v/oneDay), 10) + "d"
	}
	return v.String()
}

// Type implements pflag.Value.
func (d *longDuration) Type() string { return "duration" }
