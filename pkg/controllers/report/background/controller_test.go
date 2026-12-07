package background

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-logr/logr"
	policiesv1beta1 "github.com/kyverno/api/api/policies.kyverno.io/v1beta1"
	reportsv1 "github.com/kyverno/kyverno/api/reports/v1"
	celengine "github.com/kyverno/kyverno/pkg/cel/engine"
	versionedfake "github.com/kyverno/kyverno/pkg/client/clientset/versioned/fake"
	kyvernoinformers "github.com/kyverno/kyverno/pkg/client/informers/externalversions"
	policiesv1beta1listers "github.com/kyverno/kyverno/pkg/client/listers/policies.kyverno.io/v1beta1"
	"github.com/kyverno/kyverno/pkg/clients/dclient"
	reportresource "github.com/kyverno/kyverno/pkg/controllers/report/resource"
	reportutils "github.com/kyverno/kyverno/pkg/utils/report"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/metadata/metadatainformer"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
)

type failingValidatingPolicyLister struct {
	policiesv1beta1listers.ValidatingPolicyLister
}

func (f *failingValidatingPolicyLister) List(labels.Selector) ([]*policiesv1beta1.ValidatingPolicy, error) {
	return nil, errors.New("transient validating policy lister error")
}

type fakeMetadataCache struct {
	resource reportresource.Resource
	gvk      schema.GroupVersionKind
	gvr      schema.GroupVersionResource
	exists   bool
	keys     []string
	handler  reportresource.EventHandler
}

func (f *fakeMetadataCache) GetResourceHash(types.UID) (reportresource.Resource, schema.GroupVersionKind, schema.GroupVersionResource, bool) {
	return f.resource, f.gvk, f.gvr, f.exists
}

func (f *fakeMetadataCache) GetAllResourceKeys() []string { return f.keys }

func (f *fakeMetadataCache) UpdateResourceHash(schema.GroupVersionResource, types.UID, reportresource.Resource) {
}

func (f *fakeMetadataCache) AddEventHandler(handler reportresource.EventHandler) {
	f.handler = handler
}

func (f *fakeMetadataCache) Warmup(context.Context) error { return nil }

type captureQueue struct {
	workqueue.TypedRateLimitingInterface[string]
	lastDelay time.Duration
	lastKey   string
}

func (c *captureQueue) AddAfter(item string, delay time.Duration) {
	c.lastDelay = delay
	c.lastKey = item
	c.TypedRateLimitingInterface.AddAfter(item, delay)
}

func TestReconcile_NoReconcileNeeded_StillRearmed(t *testing.T) {
	const (
		namespace  = "default"
		uid        = "pod-uid-123"
		hash       = "test-hash"
		forceDelay = time.Hour
	)

	key := namespace + "/" + uid

	report := &reportsv1.EphemeralReport{
		ObjectMeta: metav1.ObjectMeta{
			Name:      uid,
			Namespace: namespace,
			Labels: map[string]string{
				reportutils.LabelResourceHash: hash,
			},
			Annotations: map[string]string{
				annotationLastScanTime: time.Now().Format(time.RFC3339),
			},
		},
	}

	reportIndexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{
		cache.NamespaceIndex: cache.MetaNamespaceIndexFunc,
	})
	if err := reportIndexer.Add(report); err != nil {
		t.Fatalf("failed to add report to indexer: %v", err)
	}

	celpolexIndexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{
		cache.NamespaceIndex: cache.MetaNamespaceIndexFunc,
	})

	baseQ := workqueue.NewTypedRateLimitingQueueWithConfig(
		workqueue.DefaultTypedControllerRateLimiter[string](),
		workqueue.TypedRateLimitingQueueConfig[string]{Name: "test-background-scan"},
	)
	cq := &captureQueue{TypedRateLimitingInterface: baseQ}

	ctrl := &controller{
		celpolexListener: celengine.NewPolicyExceptionLister(policiesv1beta1listers.NewPolicyExceptionLister(celpolexIndexer), "*"),
		bgscanrLister: cache.NewGenericLister(
			reportIndexer,
			schema.GroupVersionResource{Group: "reports.kyverno.io", Version: "v1", Resource: "ephemeralreports"}.GroupResource(),
		),
		metadataCache: &fakeMetadataCache{
			resource: reportresource.Resource{
				Name:      "test-pod",
				Namespace: namespace,
				Hash:      hash,
			},
			gvk:    schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Pod"},
			gvr:    schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"},
			exists: true,
		},
		queue:      cq,
		forceDelay: forceDelay,
	}

	if err := ctrl.reconcile(context.Background(), logr.Discard(), key, namespace, uid); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}

	if cq.lastKey != key {
		t.Fatalf("expected key %q, got %q", key, cq.lastKey)
	}
	if cq.lastDelay != forceDelay {
		t.Fatalf("expected delay %v, got %v", forceDelay, cq.lastDelay)
	}
}

func TestReconcile_ListerError_StillRearmed(t *testing.T) {
	const (
		namespace  = "default"
		uid        = "pod-uid-err"
		forceDelay = time.Hour
	)

	key := namespace + "/" + uid

	baseQ := workqueue.NewTypedRateLimitingQueueWithConfig(
		workqueue.DefaultTypedControllerRateLimiter[string](),
		workqueue.TypedRateLimitingQueueConfig[string]{Name: "test-background-scan-err"},
	)
	cq := &captureQueue{TypedRateLimitingInterface: baseQ}

	ctrl := &controller{
		vpolLister: &failingValidatingPolicyLister{},
		metadataCache: &fakeMetadataCache{
			resource: reportresource.Resource{
				Name:      "test-pod",
				Namespace: namespace,
				Hash:      "hash",
			},
			gvk:    schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Pod"},
			gvr:    schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"},
			exists: true,
		},
		queue:      cq,
		forceDelay: forceDelay,
	}

	if err := ctrl.reconcile(context.Background(), logr.Discard(), key, namespace, uid); err == nil {
		t.Fatal("expected reconcile to return error")
	}

	if cq.lastKey != key {
		t.Fatalf("expected key %q, got %q", key, cq.lastKey)
	}
	if cq.lastDelay != forceDelay {
		t.Fatalf("expected delay %v, got %v", forceDelay, cq.lastDelay)
	}
}

type scanCountingClient struct {
	dclient.Interface
	scans int
}

func (c *scanCountingClient) GetResource(context.Context, string, string, string, string, ...string) (*unstructured.Unstructured, error) {
	c.scans++
	return &unstructured.Unstructured{}, nil
}

func TestResourceDiscoveryDoesNotTriggerSecondBackgroundScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			namespace  = "default"
			uid        = "configmap-uid"
			key        = namespace + "/" + uid
			forceDelay = time.Hour
		)
		metadataCache := &fakeMetadataCache{
			resource: reportresource.Resource{Namespace: namespace, Name: "configmap", Hash: "initial-hash"},
			gvk:      corev1.SchemeGroupVersion.WithKind("ConfigMap"),
			gvr:      corev1.SchemeGroupVersion.WithResource("configmaps"),
			exists:   true,
			keys:     []string{key},
		}
		resourceClient := &scanCountingClient{}
		kyvernoClient := versionedfake.NewSimpleClientset()
		exceptionInformer := kyvernoinformers.NewSharedInformerFactory(kyvernoClient, 0).Policies().V1beta1().PolicyExceptions()
		namespaceInformer := informers.NewSharedInformerFactory(nil, 0).Core().V1().Namespaces()
		require.NoError(t, namespaceInformer.Informer().GetIndexer().Add(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}},
		))
		ctrl := NewController(
			resourceClient, kyvernoClient, metadatainformer.NewSharedInformerFactory(nil, 0),
			nil, nil, nil, nil, nil, nil, exceptionInformer,
			nil, nil, nil, nil, nil, nil, nil, nil,
			namespaceInformer, metadataCache, forceDelay, nil, nil, false, "*", nil, nil, nil, nil,
		).(*controller)
		defer ctrl.queue.ShutDown()

		scan := func() {
			t.Helper()
			require.Equal(t, 1, ctrl.queue.Len())
			item, shutdown := ctrl.queue.Get()
			require.False(t, shutdown)
			defer ctrl.queue.Done(item)
			require.Equal(t, key, item)
			require.NoError(t, ctrl.reconcile(t.Context(), logr.Discard(), item, namespace, uid))
		}

		metadataCache.handler(reportresource.Added, uid, metadataCache.gvk, metadataCache.resource)
		ctrl.addVP(&policiesv1beta1.ValidatingPolicy{})
		scan()
		require.Equal(t, 1, resourceClient.scans)

		// An empty ephemeral report cache models the report after aggregation removes it.
		time.Sleep(enqueueDelay)
		synctest.Wait()
		if ctrl.queue.Len() > 0 {
			scan()
		}
		require.Equal(t, 1, resourceClient.scans, "resource discovery triggered a second background scan")

		time.Sleep(forceDelay - enqueueDelay)
		synctest.Wait()
		scan()

		metadataCache.resource.Hash = "updated-hash"
		metadataCache.handler(reportresource.Modified, uid, metadataCache.gvk, metadataCache.resource)
		require.Zero(t, ctrl.queue.Len())
		time.Sleep(enqueueDelay)
		synctest.Wait()
		scan()

		ctrl.updateVP(&policiesv1beta1.ValidatingPolicy{}, &policiesv1beta1.ValidatingPolicy{
			ObjectMeta: metav1.ObjectMeta{ResourceVersion: "2"},
		})
		scan()
		require.Equal(t, 4, resourceClient.scans)

		// New resources must also be queued when no policy event occurs.
		newResource := reportresource.Resource{Namespace: namespace, Name: "new-configmap", Hash: "new-hash"}
		metadataCache.handler(reportresource.Added, "new-configmap-uid", metadataCache.gvk, newResource)
		require.Equal(t, 1, ctrl.queue.Len())
		item, shutdown := ctrl.queue.Get()
		require.False(t, shutdown)
		defer ctrl.queue.Done(item)
		require.Equal(t, namespace+"/new-configmap-uid", item)
	})
}
