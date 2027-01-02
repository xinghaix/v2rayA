package router

import (
	"context"
	"crypto/md5"
	"embed"
	"fmt"
	"io"
	"io/fs"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/pkg/server/jwt"
	"github.com/v2rayA/v2rayA/pkg/server/reqCache"
	"github.com/v2rayA/v2rayA/pkg/util/log"
	"github.com/v2rayA/v2rayA/server/controller"
	"github.com/vearutop/statigz"
)

var (
	httpServerMu sync.Mutex
	httpServer   *http.Server
)

//go:embed web
var webRoot embed.FS

// relativeFS implements fs.FS
type relativeFS struct {
	root        fs.FS
	relativeDir string
}

func (c relativeFS) Open(name string) (fs.File, error) {
	return c.root.Open(filepath.Join(c.relativeDir, name))
}

func cachedHTML(html []byte) func(ctx *gin.Context) {
	etag := fmt.Sprintf("W/%x", md5.Sum(html))
	h := string(html)
	return func(ctx *gin.Context) {
		if ctx.IsAborted() {
			return
		}
		ctx.Header("Content-Type", "text/html; charset=utf-8")
		// no-cache: the entry page names hashed assets that vanish on every
		// upgrade; a copy served from cache without revalidation loads a
		// bundle that no longer exists and shows a blank page. The ETag
		// still makes the revalidation a 304.
		ctx.Header("Cache-Control", "no-cache")
		ctx.Header("ETag", etag)
		if match := ctx.GetHeader("If-None-Match"); match != "" {
			if strings.Contains(match, etag) {
				ctx.Status(http.StatusNotModified)
				return
			}
		}
		ctx.String(http.StatusOK, h)
	}
}

func safeStatigzHandler(fsys fs.FS) (http.Handler, bool) {
	fi, err := fs.Stat(fsys, ".")
	if err != nil || !fi.IsDir() {
		return nil, false
	}

	readDirFS, ok := fsys.(fs.ReadDirFS)
	if !ok {
		return nil, false
	}

	var handler http.Handler
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		handler = statigz.FileServer(readDirFS)
	}()

	if panicked || handler == nil {
		return nil, false
	}

	return handler, true
}

type immutableHeaderWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *immutableHeaderWriter) WriteHeader(statusCode int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		if statusCode == http.StatusOK || statusCode == http.StatusNotModified {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *immutableHeaderWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func registerEmbeddedRoute(r gin.IRoutes, routePrefix string, fsCandidates ...fs.FS) bool {
	prefix := ""
	if group, ok := r.(*gin.RouterGroup); ok {
		prefix = group.BasePath()
	} else if engine, ok := r.(*gin.Engine); ok {
		prefix = engine.BasePath()
	}
	staticPrefix := filepath.ToSlash(filepath.Join(prefix, routePrefix))
	if !strings.HasPrefix(staticPrefix, "/") {
		staticPrefix = "/" + staticPrefix
	}

	for _, candidate := range fsCandidates {
		if candidate == nil {
			continue
		}

		handler, ok := safeStatigzHandler(candidate)
		if !ok {
			continue
		}

		stripped := http.StripPrefix(staticPrefix, handler)
		r.GET(routePrefix+"/*w", func(c *gin.Context) {
			stripped.ServeHTTP(&immutableHeaderWriter{ResponseWriter: c.Writer}, c.Request)
		})
		return true
	}

	return false
}

func ServeGUI(r gin.IRoutes) {
	webDir := conf.GetEnvironmentConfig().WebDir
	if webDir == "" {
		webFS, err := fs.Sub(webRoot, "web")
		if err != nil {
			log.Fatal("fs.Sub: %v", err)
		}

		// --- /static/* route (used by legacy gui Vite build) ---
		var staticCandidates []fs.FS
		if sub, subErr := fs.Sub(webFS, "static"); subErr == nil {
			staticCandidates = append(staticCandidates, sub)
		}
		// Backward-compatible fallback for legacy builds that emit hashed assets at web root.
		staticCandidates = append(staticCandidates, webFS)
		_ = registerEmbeddedRoute(r, "/static", staticCandidates...)

		// --- /_nuxt/* route (used by ngui Nuxt 3 build) ---
		if sub, subErr := fs.Sub(webFS, "_nuxt"); subErr == nil {
			_ = registerEmbeddedRoute(r, "/_nuxt", sub)
		}

		f, err := webFS.Open("index.html")
		if err != nil {
			log.Fatal("webFS.Open index.html:", err)
		}
		defer f.Close()
		html, err := io.ReadAll(f)
		if err != nil {
			log.Fatal("ReadAll index.html: %v", err)
		}
		r.GET("/", cachedHTML(html))
		if favicon, favErr := webFS.Open("favicon.ico"); favErr == nil {
			defer favicon.Close()
			favData, _ := io.ReadAll(favicon)
			favEtag := fmt.Sprintf("W/%x", md5.Sum(favData))
			r.GET("/favicon.ico", func(c *gin.Context) {
				c.Header("Cache-Control", "public, max-age=86400")
				c.Header("ETag", favEtag)
				if match := c.GetHeader("If-None-Match"); match != "" && strings.Contains(match, favEtag) {
					c.Status(http.StatusNotModified)
					return
				}
				c.Data(http.StatusOK, "image/x-icon", favData)
			})
		}
	} else {
		if _, err := os.Stat(webDir); os.IsNotExist(err) {
			log.Warn("web files cannot be found at %v. web UI cannot be served", webDir)
		} else {
			// --- /static/* route (dev mode, legacy gui) ---
			staticDir := filepath.Join(webDir, "static")
			if info, statErr := os.Stat(staticDir); statErr == nil && info.IsDir() {
				r.Static("/static", staticDir)
			} else {
				// Backward-compatible fallback for legacy builds that emit hashed assets at web root.
				r.Static("/static", webDir)
			}

			// --- /_nuxt/* route (dev mode, ngui) ---
			// Directory not existing is silently skipped, compatible with legacy gui dev mode
			nuxtDir := filepath.Join(webDir, "_nuxt")
			if info, statErr := os.Stat(nuxtDir); statErr == nil && info.IsDir() {
				r.Static("/_nuxt", nuxtDir)
			}

			f, err := os.Open(filepath.Join(webDir, "index.html"))
			if err != nil {
				log.Fatal("Open index.html: %v", err)
			}
			defer f.Close()
			html, err := io.ReadAll(f)
			if err != nil {
				log.Fatal("ReadAll index.html: %v", err)
			}
			r.GET("/", cachedHTML(html))
			favPath := filepath.Join(webDir, "favicon.ico")
			if _, favErr := os.Stat(favPath); favErr == nil {
				r.StaticFile("/favicon.ico", favPath)
			}
		}
	}

	app := conf.GetEnvironmentConfig()

	if app.Socket != "" {
		log.Alert("v2rayA is listening at unix:%v", app.Socket)
		return
	}

	ip, port, _ := net.SplitHostPort(app.Address)
	addrs, err := net.InterfaceAddrs()
	if net.ParseIP(ip).IsUnspecified() && err == nil {
		for _, u := range listeningURLs(port, addrs) {
			printRunningAt(u)
		}
	} else {
		printRunningAt("http://" + app.Address)
	}
}

func listeningURLs(port string, addrs []net.Addr) []string {
	urls := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		ipnet, ok := addr.(*net.IPNet)
		if !ok || ipnet.IP == nil {
			continue
		}
		if ipnet.IP.IsLinkLocalUnicast() || ipnet.IP.IsLinkLocalMulticast() {
			continue
		}
		urls = append(urls, "http://"+net.JoinHostPort(ipnet.IP.String(), port))
	}
	return urls
}

func nocache(c *gin.Context) {
	c.Header("Cache-Control", "no-cache, no-store, max-age=0, must-revalidate")
	c.Header("Pragma", "no-cache")
	c.Header("Expires", "0")
}

// reqCacheMutationsOnly applies idempotency deduplication only to mutating
// HTTP methods and marks read-only GET/HEAD requests to bypass RespCache so
// large polling payloads (/api/touch, /api/requests) never stay pinned in RAM.
func reqCacheMutationsOnly(c *gin.Context) {
	if c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead {
		c.Set(common.NoRespCacheKey, true)
		c.Next()
		return
	}
	reqCache.ReqCache(c)
}

func Run() error {
	engine := gin.New()
	//ginpprof.Wrap(engine)
	engine.Use(gin.Recovery())
	corsConfig := cors.DefaultConfig()
	corsConfig.AllowAllOrigins = true
	corsConfig.AllowMethods = []string{
		"GET", "POST", "DELETE", "PUT", "PATCH", "OPTIONS", "HEAD",
	}
	corsConfig.AllowWebSockets = true
	corsConfig.AllowCredentials = true
	corsConfig.AddAllowHeaders("Authorization", common.RequestIdHeader)
	corsConfig.AddExposeHeaders("Content-Disposition")
	engine.Use(cors.New(corsConfig))
	app := conf.GetEnvironmentConfig()
	root := engine.Group(app.BaseUrl)
	gzipMW := apiGzip()
	noAuthNoCache := root.Group("api",
		nocache,
		gzipMW,
	)
	{
		noAuthNoCache.POST("login", controller.PostLogin)
		noAuthNoCache.POST("account", controller.PostAccount)
	}
	noAuth := root.Group("api",
		nocache,
		gzipMW,
		reqCacheMutationsOnly,
	)
	{
		noAuth.GET("version", controller.GetVersion)
		noAuth.GET("account", controller.GetAccount)
	}
	requireAccount := func(ctx *gin.Context) {
		if !configure.HasAnyAccounts() {
			common.ResponseNoCache(ctx, common.UNAUTHORIZED, gin.H{
				"first": true,
			})
			ctx.Abort()
			return
		}
	}
	authNoCache := root.Group("api",
		nocache,
		gzipMW,
		requireAccount,
		jwt.JWTAuth(false),
	)
	{
		authNoCache.PUT("password", controller.PutPassword)
	}
	auth := root.Group("api",
		nocache,
		gzipMW,
		requireAccount,
		jwt.JWTAuth(false),
		reqCacheMutationsOnly,
	)
	{
		auth.POST("import", controller.PostImport)
		auth.GET("touch", controller.GetTouch)
		auth.DELETE("touch", controller.DeleteTouch)
		auth.POST("connection", controller.PostConnection)
		auth.DELETE("connection", controller.DeleteConnection)
		auth.POST("v2ray", controller.PostV2ray)
		auth.DELETE("v2ray", controller.DeleteV2ray)
		auth.GET("nodeLatency", controller.GetNodeLatency)
		auth.GET("pingLatency", controller.GetPingLatency)
		auth.GET("httpLatency", controller.GetHttpLatency)
		auth.GET("sharingAddress", controller.GetSharingAddress)
		auth.GET("remoteGFWListVersion", controller.GetRemoteGFWListVersion)
		auth.GET("setting", controller.GetSetting)
		auth.PUT("setting", controller.PutSetting)
		auth.GET("gfwList", controller.GetGFWList)
		auth.PUT("gfwList", controller.PutGFWList)
		auth.DELETE("gfwList", controller.DeleteGFWList)
		auth.GET("geoAssets", controller.GetGeoAssets)
		auth.PUT("geoAssets", controller.PutGeoAsset)
		auth.DELETE("geoAssets", controller.DeleteGeoAsset)
		auth.PUT("subscription", controller.PutSubscription)
		auth.PATCH("subscription", controller.PatchSubscription)
		auth.GET("subscription/snapshots", controller.GetSubscriptionSnapshots)
		auth.POST("subscription/rollback", controller.PostSubscriptionRollback)
		auth.POST("certPin/refresh", controller.PostCertPinRefresh)
		auth.GET("ports", controller.GetPorts)
		auth.PUT("ports", controller.PutPorts)
		auth.GET("customInbound", controller.GetCustomInbound)
		auth.POST("customInbound", controller.PostCustomInbound)
		auth.DELETE("customInbound", controller.DeleteCustomInbound)
		auth.GET("dnsRules", controller.GetDnsRules)
		auth.PUT("dnsRules", controller.PutDnsRules)
		auth.GET("routingA", controller.GetRoutingA)
		auth.POST("routingA/import", controller.PostRoutingAImport)
		auth.GET("params", controller.GetParams)
		auth.PUT("routingA", controller.PutRoutingA)
		auth.GET("outbounds", controller.GetOutbounds)
		auth.GET("egress", controller.GetEgress)
		auth.GET("outbound", controller.GetOutbound)
		auth.POST("outbound", controller.PostOutbound)
		auth.PUT("outbound", controller.PutOutbound)
		auth.PUT("outboundActive", controller.PutOutboundActive)
		auth.PUT("outboundConnections", controller.PutOutboundConnections)
		auth.PUT("outboundSelection", controller.PutOutboundSelection)
		auth.DELETE("outbound", controller.DeleteOutbound)
		auth.GET("message", controller.WsMessage)
		auth.GET("logger", controller.GetLogger)
		auth.GET("requests", controller.GetRequests)
		auth.PUT("requests/config", controller.PutRequestsConfig)
		auth.DELETE("requests", controller.DeleteRequests)
		auth.POST("requests/close", controller.PostCloseRequests)
		auth.GET("domainsExcluded", controller.GetDomainsExcluded)
		auth.GET("tproxyWhiteIpGroups", controller.GetTproxyWhiteIpGroups)
		auth.PUT("domainsExcluded", controller.PutDomainsExcluded)
		auth.PUT("tproxyWhiteIpGroups", controller.PutTproxyWhiteIpGroups)
		auth.GET("tproxyLanClients", controller.GetTproxyLanClients)
		auth.PUT("tproxyLanClients", controller.PutTproxyLanClients)
		auth.GET("tproxyLanClients/neighbors", controller.GetTproxyLanNeighbors)
	}

	ServeGUI(root)

	var l net.Listener
	var err error
	if app.Socket != "" {
		_ = os.Remove(app.Socket)
		l, err = net.Listen("unix", app.Socket)
		if err != nil {
			return fmt.Errorf("router: failed to listen on unix socket %v: %w", app.Socket, err)
		}
		if err = os.Chmod(app.Socket, 0777); err != nil {
			log.Warn("failed to chmod unix socket %v: %v", app.Socket, err)
		}
	} else {
		addr := app.Address
		l, err = net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("router: failed to listen on %v: %w", addr, err)
		}
	}

	srv := newHTTPServer(engine)
	httpServerMu.Lock()
	httpServer = srv
	httpServerMu.Unlock()
	defer func() {
		httpServerMu.Lock()
		httpServer = nil
		httpServerMu.Unlock()
	}()

	err = srv.Serve(l)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func newHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:                      handler,
		ReadHeaderTimeout:            10 * time.Second,
		IdleTimeout:                  120 * time.Second,
		MaxHeaderValueCount:          256,
		DisableImplicitMultipartForm: true,
		QueryLimits: url.QueryLimits{
			MaxValueCount: 1000,
		},
		PostFormLimits: http.PostFormLimits{
			MaxMemory:     16 << 20,
			MaxValueCount: 1000,
		},
		MultipartFormLimits: multipart.FormLimits{
			MaxMemory:           16 << 20,
			MaxFileDisk:         32 << 20,
			MaxPartCount:        64,
			MaxHeaderValueCount: 256,
		},
	}
}

// Shutdown gracefully stops the HTTP server started by Run.
// It is safe to call even if Run has not been called or has already returned.
func Shutdown(ctx context.Context) error {
	httpServerMu.Lock()
	srv := httpServer
	httpServerMu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

func printRunningAt(address string) {
	log.Alert("v2rayA is listening at %v", address)
}
