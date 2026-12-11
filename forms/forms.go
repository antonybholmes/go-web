package forms

import (
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/gabriel-vasile/mimetype"
	"github.com/gin-gonic/gin"
)

type (
	FormParser struct {
		parseErr error
		maxBytes int64
		once     sync.Once
	}

	FormFile struct {
		Content     multipart.File
		Close       func() error
		Filename    string
		ContentType string
		Size        int64
	}
)

const (
	MaxBytes       = 10 << 20 // 10 MB
	bodyLimitedKey = "formparser.bodyLimited"
)

func NewFormParser() *FormParser {
	return &FormParser{maxBytes: MaxBytes}
}

func (p *FormParser) MaxBytes() int64 {
	return p.maxBytes
}

func (p *FormParser) SetMaxBody(maxBytes int64) *FormParser {
	p.maxBytes = maxBytes
	return p
}

func (p *FormParser) ensureParsed(c *gin.Context) (*multipart.Form, error) {
	if _, exists := c.Get(bodyLimitedKey); !exists {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, p.maxBytes)
		c.Set(bodyLimitedKey, true)
	}
	return c.MultipartForm() // Go caches the result on c.Request.MultipartForm after the 1st call
}

func (p *FormParser) Field(c *gin.Context, field string) (string, error) {
	if _, err := p.ensureParsed(c); err != nil {
		return "", err // Surfaces *http.MaxBytesError immediately
	}

	return c.PostForm(field), nil
}

// Get all files with same name, e.g. images
func (p *FormParser) GetFormFileGroup(c *gin.Context, field string) ([]*FormFile, func(), error) {
	form, err := p.ensureParsed(c)

	if err != nil {
		return nil, nil, err // Surfaces *http.MaxBytesError immediately instead of hiding it!
	}

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, p.maxBytes)

	files := form.File[field]

	if len(files) == 0 {
		_ = form.RemoveAll()
		return nil, nil, errors.New("a multipart file field named " + field + " is required")
	}

	formFiles := make([]*FormFile, 0, len(files))

	for _, file := range files {
		contentType := file.Header.Get("Content-Type")

		if contentType == "" {
			contentType = "application/octet-stream"
		}

		if !ValidMetadata(file.Filename, 1024) || !ValidMetadata(contentType, 255) {
			c.Request.MultipartForm.RemoveAll()
			return nil, nil, errors.New("invalid file metadata")
		}

		openedFile, err := file.Open()

		if err != nil {
			c.Request.MultipartForm.RemoveAll()
			return nil, nil, err
		}

		formFiles = append(formFiles, &FormFile{
			Content:     openedFile,
			Filename:    filepath.Base(file.Filename),
			ContentType: contentType,
			Size:        file.Size,
		})
	}

	// Helper to close any opened files and remove temp disk files
	cleanup := func() {
		for _, ff := range formFiles {
			if ff.Content != nil {
				_ = ff.Content.Close()
			}
		}
		_ = c.Request.MultipartForm.RemoveAll()
	}

	return formFiles, cleanup, nil
}

func (p *FormParser) GetFormFile(c *gin.Context, field string) (*FormFile, error) {
	if _, err := p.ensureParsed(c); err != nil {
		return nil, err // Surfaces *http.MaxBytesError immediately
	}

	file, err := c.FormFile(field)

	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return nil, errors.New("request body too large")
		} else {
			return nil, errors.New("a multipart file field named " + field + " is required")
		}
	}

	// // clean up but seems unnecessary if no multipart form was created
	// if p.c.Request.MultipartForm != nil {
	// 	defer func() {
	// 		if err := p.c.Request.MultipartForm.RemoveAll(); err != nil {
	// 			log.Error().Msgf("remove multipart temporary files: %v", err)
	// 		}
	// 	}()
	// }

	contentType := file.Header.Get("Content-Type")

	if contentType == "" {
		contentType = "application/octet-stream"
	}

	if !ValidMetadata(file.Filename, 1024) || !ValidMetadata(contentType, 255) {
		return nil, errors.New("invalid file metadata")
	}

	cleanup := func() error {
		if c.Request.MultipartForm != nil {
			return c.Request.MultipartForm.RemoveAll()
		}
		return nil
	}

	content, err := file.Open()

	if err != nil {
		_ = cleanup()
		return nil, err
	}

	return &FormFile{
		Content:     content,
		Filename:    filepath.Base(file.Filename),
		ContentType: contentType,
		Size:        file.Size,
		Close:       cleanup,
	}, nil
}

// GetFormFiles returns the requested multipart files in the order of the field names.
func (p *FormParser) GetFormFiles(c *gin.Context, fields ...string) ([]*FormFile, error) {
	formFiles := make([]*FormFile, 0, len(fields))

	for _, field := range fields {
		formFile, err := p.GetFormFile(c, field)
		if err != nil {
			return nil, err
		}

		formFiles = append(formFiles, formFile)
	}

	return formFiles, nil
}

// GetFormFileMap returns the requested multipart files keyed by field name.
func (p *FormParser) GetFormFileMap(c *gin.Context, fields ...string) (map[string]*FormFile, error) {
	fileMap := make(map[string]*FormFile, len(fields))

	for _, field := range fields {
		formFile, err := p.GetFormFile(c, field)
		if err != nil {
			return nil, err
		}

		fileMap[field] = formFile
	}

	return fileMap, nil
}

func ValidMetadata(value string, maxBytes int) bool {
	return len(value) <= maxBytes && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

func DetectMIME(file io.ReadSeeker) (*mimetype.MIME, error) {
	mtype, err := mimetype.DetectReader(file)
	if err != nil {
		return nil, err
	}

	// Reset stream back to the beginning for downstream consumers
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}

	return mtype, nil

	// buffer := make([]byte, 512)
	// n, err := io.ReadFull(file, buffer)
	// // io.EOF (empty file) and io.ErrUnexpectedEOF (< 512 bytes) are valid here
	// if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
	// 	return "", err
	// }

	// // Reset the file position back to byte 0
	// if _, err := file.Seek(0, io.SeekStart); err != nil {
	// 	return "", err
	// }

	// // Slice buffer[:n] so trailing zero-bytes don't skew detection on small files
	// return http.DetectContentType(buffer[:n]), nil
}
