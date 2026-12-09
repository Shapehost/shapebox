package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/machines"
)

func TestRawAndroidAccessRefusalIsDistinct(t *testing.T) {
	w := httptest.NewRecorder()
	machineError(w, machines.ErrRawAndroidAccess)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "raw_android_access_not_offered") {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestAndroidRoutesExposeOnlyTypedActions(t *testing.T) {
	h := &Handler{}
	for _, path := range []string{
		"/v1/projects/p/machines/m/android/adb",
		"/v1/projects/p/machines/m/android/adb/shell",
		"/v1/projects/p/machines/m/android/tunnel",
		"/v1/projects/p/machines/m/android/shell",
		"/v1/projects/p/machines/m/android/forward",
	} {
		r := httptest.NewRequest(http.MethodPost, path, nil)
		if h.androidRequest(httptest.NewRecorder(), r, auth.Principal{}) {
			t.Fatal("non-action Android route handled", path)
		}
	}
}
