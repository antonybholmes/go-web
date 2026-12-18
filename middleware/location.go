package middleware

import (
	"errors"
	"fmt"
	"time"

	"github.com/antonybholmes/go-sys/log"
	webloc "github.com/antonybholmes/go-web/location"
	"github.com/gin-gonic/gin"
	"github.com/oschwald/geoip2-golang/v2"
)

type ()

const (
	TimezoneHeader = "Timezone"
	//TimezoneContextKey = "timezone"
	LocationContextKey = "location"
)

func LocationMiddleware(mmdb string) gin.HandlerFunc {
	return func(c *gin.Context) {

		location, err := FindLocation(c, mmdb)

		// We note the location error, but we store
		// what was successfully determined so far
		if err != nil {
			log.Debug().Msgf("location error: %v", err)
		}

		// Store *time.Location in Gin context

		c.Set(LocationContextKey, location)
		c.Next()
	}
}

func FindLocation(c *gin.Context, mmdb string) (*webloc.Location, error) {
	location := &webloc.Location{Timezone: webloc.NoTimezone()}

	// first use timezone header
	tzHeader := c.GetHeader(TimezoneHeader)

	if tzHeader != "" {
		tz, err := time.LoadLocation(tzHeader)

		// If heading present, throw error if invalid timezone
		if err == nil {
			location.Timezone = webloc.NewTimezone(tz)
		}
	}

	// now lets use the GeoIP database to fill in location details if available

	db, err := geoip2.Open(mmdb)
	if err != nil {
		return location, errors.New("no geo ip database found")
	}

	defer db.Close()

	ip, err := webloc.GetRealClientIP(c)
	if err != nil {
		return location, fmt.Errorf("invalid IP address: %v", err)
	}

	log.Debug().Msgf("client IP: %v", ip)

	record, err := db.City(ip)
	if err != nil {
		return location, errors.New("failed to get city record")
	}

	if !record.HasData() {
		return location, errors.New("no data found for this IP")
	}

	//location.Country = record.Country.Names.English
	location.Country = record.Country.ISOCode
	location.Region = record.Subdivisions[0].ISOCode //.Names.English
	location.City = record.City.Names.English

	tz, err := webloc.ParseTimezone(record.Location.TimeZone)

	// If heading present, throw error if invalid timezone
	if err != nil {
		return location, errors.New("invalid timezone")
	}

	location.Timezone = tz

	// For the moment we don't need coordinates
	// if record.Location.HasCoordinates() {
	// 	location.Latitude = *record.Location.Latitude
	// 	location.Longitude = *record.Location.Longitude
	// }

	return location, nil
}

func GetLocation(c *gin.Context) (*webloc.Location, error) {
	loc, exists := c.Get(LocationContextKey)

	if !exists {
		return nil, errors.New("location not found in context")
	}

	if location, ok := loc.(*webloc.Location); ok {
		return location, nil
	}

	return nil, errors.New("invalid location in context")
}

// // GetTimezone retrieves the timezone from the Gin context.
// // Returns an error if the timezone is not found or invalid.
// func GetTimezone(c *gin.Context) (*time.Location, error) {
// 	tz, exists := c.Get(TimezoneContextKey)

// 	if !exists {
// 		return nil, errors.New("timezone not found in context")
// 	}

// 	if loc, ok := tz.(*time.Location); ok {
// 		return loc, nil
// 	}

// 	return nil, errors.New("invalid timezone in context")
// }
