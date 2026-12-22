package anypoint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/customdiff"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
	"github.com/iancoleman/strcase"
	"github.com/mulesoft-anypoint/anypoint-client-go/apim"
	"github.com/mulesoft-anypoint/anypoint-client-go/apim_upstream"
	flexgateway "github.com/mulesoft-anypoint/anypoint-client-go/flexgateway"
)

const FLEX_GATEWAY_TECHNOLOGY = "flexGateway"

func resourceApimFlexGateway() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceApimFlexGatewayCreate,
		ReadContext:   resourceApimFlexGatewayRead,
		UpdateContext: resourceApimFlexGatewayUpdate,
		DeleteContext: resourceApimFlexGatewayDelete,
		Description: `
		Create an API Manager Instance of type Flex Gateway.
		When an API instance of type Flex Gateway is created, it has automatically a default upstream linked to the endpoint_uri and a routing that points to this one.
		This provider will remove all default routings and upstreams.
		`,
		Schema: map[string]*schema.Schema{
			"last_updated": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "The last time this resource has been updated locally.",
			},
			"id": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The API Manager Flex Gateway instance id.",
			},
			"audit": {
				Type:        schema.TypeMap,
				Computed:    true,
				Description: "The instance's auditing data",
			},
			"master_organization_id": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The root business group id",
			},
			"org_id": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The organization id where the flex gateway instance is defined.",
			},
			"env_id": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The environment id where the flex gateway instance is defined.",
			},
			"instance_label": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     nil,
				Description: "The Instance's label",
			},
			"asset_group_id": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The API specification's business group id",
			},
			"asset_id": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The API specification's asset id in exchange",
			},
			"asset_version": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "The API specification's version number in exchange. Can be updated in place within the same major version; a different major version forces replacement.",
			},
			"product_version": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The instance's asset major version number ",
			},
			"description": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "The description of the instance",
			},
			"tags": {
				Type:             schema.TypeList,
				Optional:         true,
				Description:      "List of tags. Anypoint stores tags lowercased and de-duplicated, so tags that differ only by case are rejected.",
				DiffSuppressFunc: diffSuppressTagsCaseInsensitive,
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
			},
			"order": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "The order of this instance in the API Manager instances list",
			},
			"provider_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     nil,
				Description: "The client identity provider's id to use for this instance",
			},
			"deprecated": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "True if the instance is deprecated",
			},
			"last_active_date": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The date of last activity for this instance",
			},
			"is_public": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "If this API is Public",
			},
			"technology": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The type of API Manager instance. Always equals to 'flexGateway'",
			},
			"endpoint_uri": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The endpoint URI of this instance API",
				// ValidateDiagFunc: validation.ToDiagFunc(validation.IsURLWithHTTPorHTTPS),
			},
			"endpoint_audit": {
				Type:        schema.TypeMap,
				Computed:    true,
				Description: "The instance's endpoint auditing data",
			},
			"endpoint_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "The instance's endpoint id",
			},
			"endpoint_type": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The endpoint's specification type",
			},
			"endpoint_api_gateway_version": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Endpoint's api gateway version",
			},
			"endpoint_proxy_uri": {
				Type:             schema.TypeString,
				Optional:         true,
				Description:      "Endpoint's Proxy URI",
				ValidateDiagFunc: validation.ToDiagFunc(validation.IsURLWithHTTPorHTTPS),
			},
			"endpoint_proxy_registration_uri": {
				Type:             schema.TypeString,
				Optional:         true,
				Description:      "Endpoint's Proxy registration URI",
				ValidateDiagFunc: validation.ToDiagFunc(validation.IsURLWithHTTPorHTTPS),
			},
			"endpoint_last_active_date": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Endpoint's last active date",
			},
			"endpoint_deployment_type": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "HY",
				Description: "Endpoint's deployment type",
				ValidateDiagFunc: validation.ToDiagFunc(
					validation.StringInSlice(
						[]string{"CH", "HY", "RF", "SM", "CH2"},
						false,
					),
				),
			},
			"endpoint_tls_inbound_context": {
				Type:     schema.TypeSet,
				Optional: true,
				MaxItems: 1,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"secret_group_id": {
							Type:        schema.TypeString,
							Required:    true,
							Description: "The secret group id",
						},
						"tls_context_id": {
							Type:        schema.TypeString,
							Required:    true,
							Description: "The TLS context id in the given secret group",
						},
						"name": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "The TLS context name",
						},
						"authorized": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "The TLS context authorization status",
						},
						"audit": {
							Type:        schema.TypeMap,
							Computed:    true,
							Description: "The auditing data for tls context",
						},
					},
				},
			},
			"endpoint_api_version_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "The API Manager Instance id",
			},
			"deployment_audit_created_date": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The instance's deployment auditing creation date",
			},
			"deployment_audit_updated_date": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The instance's deployment auditing update date",
			},
			"deployment_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "The instance's deployment id",
			},
			"deployment_application_id": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The instance's deployment application id",
			},
			"deployment_application_name": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The instance's deployment application name ",
			},
			"deployment_gateway_version": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "The instance's deployment gateway version. When it is not set, the platform chooses the version.",
			},
			"deployment_environment_name": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The instance's deployment environment name",
			},
			"deployment_environment_id": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The instance's deployment environment id",
			},
			"deployment_target_id": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The instance's deployment flex gateway target id",
			},
			"deployment_target_name": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The instance's deployment flex gateway target name",
			},
			"deployment_updated_date": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The instance's deployment update date",
			},
			"deployment_type": {
				Type:        schema.TypeString,
				Description: "The instance's deployment update date",
				Optional:    true,
				Default:     "HY",
				ValidateDiagFunc: validation.ToDiagFunc(
					validation.StringInSlice(
						[]string{"CH", "HY", "RF", "SM", "CH2"},
						false,
					),
				),
			},
			"deployment_overwrite": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "The API Manager Instance id",
			},
			"deployment_expected_status": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "deployed",
				Description: "The instance's deployment expected status. \"deployed\" or \"undeployed\"",
			},
			"deployment_api_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "The API Manager Instance id",
			},
			"routing": {
				Type:        schema.TypeList,
				Required:    true,
				Description: "The instance's routing mapping",
				MinItems:    1,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"label": {
							Type:        schema.TypeString,
							Required:    true,
							Description: "The route label",
						},
						"upstreams": {
							Type:        schema.TypeSet,
							Required:    true,
							Description: "Upstreams for this particular route",
							Elem: &schema.Resource{
								Schema: map[string]*schema.Schema{
									"label": {
										Type:        schema.TypeString,
										Required:    true,
										Description: "The exact label of the upstream from the list of declared upstreams.",
									},
									"id": {
										Type:        schema.TypeString,
										Computed:    true,
										Description: "The id of the upstream",
									},
									"weight": {
										Type:             schema.TypeInt,
										Required:         true,
										Description:      "The weight of this particular upstream. All upstreams for a single route should add up to 100.",
										ValidateDiagFunc: validation.ToDiagFunc(validation.IntAtMost(100)),
									},
								},
							},
						},
						"rules": {
							Type:        schema.TypeSet,
							Optional:    true,
							MaxItems:    1,
							Description: "Define methods, hosts and other settings for this route",
							Elem: &schema.Resource{
								Schema: map[string]*schema.Schema{
									"methods": {
										Type:        schema.TypeSet,
										Optional:    true,
										Description: "List of request methods that should be matched for this route. Supported values are GET, PUT, DELETE, OPTIONS, POST, PATCH, HEAD, TRACE, CONNECT",
										Elem: &schema.Schema{
											Type: schema.TypeString,
											ValidateDiagFunc: validation.ToDiagFunc(
												validation.StringInSlice(
													[]string{"GET", "PUT", "DELETE", "OPTIONS", "POST", "PATCH", "HEAD", "TRACE", "CONNECT"},
													false,
												),
											),
										},
									},
									"host": {
										Type:        schema.TypeString,
										Optional:    true,
										Default:     "",
										Description: "A regular expression to match the request host",
									},
									"path": {
										Type:        schema.TypeString,
										Optional:    true,
										Default:     "",
										Description: "A regular expression to match the request path",
									},
									"headers": {
										Type:        schema.TypeMap,
										Optional:    true,
										Default:     map[string]string{},
										Description: "Map of header names and values (regular expressions) that must be present in the request",
									},
								},
							},
						},
					},
				},
			},
			"upstreams": {
				Type:        schema.TypeList,
				Required:    true,
				MinItems:    1,
				Description: "The list of upstreams to be created for this particular api instance",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"audit": {
							Type:        schema.TypeMap,
							Computed:    true,
							Description: "The upstream's auditing data",
						},
						"id": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "The upstream's id",
						},
						"label": {
							Type:        schema.TypeString,
							Required:    true,
							Description: "The upstream's label. Used to select the upstream inside a routing.",
						},
						"uri": {
							Type:             schema.TypeString,
							Required:         true,
							Description:      "The upstram URI",
							ValidateDiagFunc: validation.ToDiagFunc(validation.IsURLWithHTTPorHTTPS),
						},
						"tls_context": {
							Type:     schema.TypeSet,
							Optional: true,
							MaxItems: 1,
							Elem: &schema.Resource{
								Schema: map[string]*schema.Schema{
									"secret_group_id": {
										Type:        schema.TypeString,
										Required:    true,
										Description: "The secret group id",
									},
									"tls_context_id": {
										Type:        schema.TypeString,
										Required:    true,
										Description: "The TLS context id in the given secret group",
									},
									"name": {
										Type:        schema.TypeString,
										Computed:    true,
										Description: "The TLS context name",
									},
									"authorized": {
										Type:        schema.TypeBool,
										Computed:    true,
										Description: "The TLS context authorization status",
									},
									"audit": {
										Type:        schema.TypeMap,
										Computed:    true,
										Description: "The auditing data for tls context",
									},
								},
							},
						},
					},
				},
			},
			"status": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The API Instance status",
			},
			"autodiscovery_instance_name": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The instance's discovery name",
			},
		},
		CustomizeDiff: customdiff.All(customizeDiffApimFlexGateway, customizeDiffAssetVersionMajor, customizeDiffTagsNoCaseDuplicates),
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
	}
}

// customizeDiffApimFlexGateway validates the routing/upstreams consistency at plan time.
func customizeDiffApimFlexGateway(ctx context.Context, rd *schema.ResourceDiff, i any) error {
	return validateRoutingUpstreams(rd)
}

func resourceApimFlexGatewayCreate(ctx context.Context, d *schema.ResourceData, m any) diag.Diagnostics {
	// init variables
	var diags diag.Diagnostics
	pco := m.(ProviderConfOutput)
	orgid := d.Get("org_id").(string)
	envid := d.Get("env_id").(string)
	authctx := getApimAuthCtx(ctx, &pco)
	// init request body
	body := newApimFlexGatewayPostBody(d)
	// execute post request
	res, httpr, err := pco.apimclient.DefaultAPI.PostApimInstance(authctx, orgid, envid).ApimInstancePostBody(*body).Execute()
	if err != nil {
		details := extractAPIErrorDetail(err, httpr)
		diags := append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Unable to create API flex gateway for org " + orgid + " and env " + envid,
			Detail:   details,
		})
		return diags
	}
	defer httpr.Body.Close()
	//update ids following the creation
	id := res.GetId()
	d.SetId(strconv.Itoa(int(id)))

	// the POST endpoints silently drop tags and deprecated: apply them with a
	// follow-up PATCH. On failure emit a warning only (an error would taint the
	// resource and force a replacement) and carry on with upstreams, routing and
	// default-upstream removal; the next apply retries through Update.
	if patch := newApimInstanceCreateFollowUpPatch(d); patch != nil {
		_, patchr, perr := pco.apimclient.DefaultAPI.PatchApimInstance(authctx, orgid, envid, d.Id()).Body(patch).Execute()
		if perr != nil {
			diags = append(diags, followUpPatchWarning(d.Id(), extractAPIErrorDetail(perr, patchr)))
		} else {
			defer patchr.Body.Close()
		}
	}

	//create all upstreams if available
	diags = append(diags, resourceApimFlexGatewayUpstreamsCreate(ctx, d, m)...)
	// updates the routing
	diags = append(diags, resourceApimFlexGatewayRoutingUpdate(ctx, d, m)...)
	// removes default upstream that is systematically created along with the api flex gateway instance
	diags = append(diags, resourceApimFlexGatewayDeleteDefaultUpstream(ctx, d, m)...)
	// the platform deploys the gateway only from the instance POST and from a PATCH carrying
	// `deployment`: upstream and routing calls never redeploy. Redeploy last, so the gateway
	// serves the final upstreams (#206). Skipped when an earlier step failed, or when the Read
	// inside the routing update found the instance gone (empty id).
	// The body is built here, after that Read, on purpose: it re-sends the deployment as the
	// platform resolved it from the instance POST (e.g. the gateway version when the config
	// leaves it unset), which is the body proven live; a config-built body was never tested.
	if !diags.HasError() && d.Id() != "" {
		diags = append(diags, resourceApimFlexGatewayRedeploy(ctx, d, m, newApimFlexGatewayRedeployBody(d),
			" - the next plan will show no difference, the deployment is sent again with the next change to this instance")...)
	}
	//perform read
	diags = append(diags, resourceApimFlexGatewayRead(ctx, d, m)...)

	return diags
}

// Create upstreams for the apim flex gateway instance if upstreams is set
func resourceApimFlexGatewayUpstreamsCreate(ctx context.Context, d *schema.ResourceData, m any) diag.Diagnostics {
	var diags diag.Diagnostics
	if input, ok := d.GetOk("upstreams"); ok {
		pco := m.(ProviderConfOutput)
		orgid := d.Get("org_id").(string)
		envid := d.Get("env_id").(string)
		id := d.Get("id").(string)
		authctx := getApimUpstreamAuthCtx(ctx, &pco)
		bodies := newApimFlexGatewayUpstreamPostBody(input.([]any))
		// loop over all new upstreams to create them
		for _, body := range bodies {
			//execute post upstream
			_, httpr, err := pco.apimupstreamclient.DefaultApi.PostApimInstanceUpstream(authctx, orgid, envid, id).UpstreamPostBody(*body).Execute()
			if err != nil {
				details := errors.New(extractAPIErrorDetail(err, httpr))
				diags = append(diags, diag.Diagnostic{
					Severity: diag.Error,
					Summary:  "Unable to create Flex Gateway upstream " + body.GetLabel() + " for instance " + id,
					Detail:   details.Error(),
				})
				return diags
			}
			defer httpr.Body.Close()
		}
		return readApimInstanceUpstreamsOnly(ctx, d, m)
	}
	return diags
}

// apimTlsContextsIsExplicitNull tells "tlsContexts": null apart from a missing
// key, which the generated client decodes the same way.
func apimTlsContextsIsExplicitNull(body []byte) bool {
	var payload struct {
		Endpoint map[string]json.RawMessage `json:"endpoint"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return false
	}
	raw, ok := payload.Endpoint["tlsContexts"]
	return ok && string(raw) == "null"
}

// refresh the state of the flex gateway instance
func resourceApimFlexGatewayRead(ctx context.Context, d *schema.ResourceData, m any) diag.Diagnostics {
	var diags diag.Diagnostics
	pco := m.(ProviderConfOutput)
	orgid := d.Get("org_id").(string)
	envid := d.Get("env_id").(string)
	id := d.Get("id").(string)
	authctx := getApimAuthCtx(ctx, &pco)
	if isComposedResourceId(id) {
		orgid, envid, id, diags = decomposeApimFlexGatewayId(d)
	}
	if diags.HasError() {
		return diags
	}

	res, httpr, err := pco.apimclient.DefaultAPI.GetApimInstanceDetails(authctx, orgid, envid, id).IncludeTlsContexts(true).Execute()
	if err != nil {
		if httpr != nil && httpr.StatusCode == 404 {
			d.SetId("")
			return nil
		}
		details := extractAPIErrorDetail(err, httpr)
		diags := append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Unable to get API manager's flex gateway instance",
			Detail:   details,
		})
		return diags
	}
	defer httpr.Body.Close()
	// read upstreams
	if diagsbis := readApimInstanceUpstreamsOnly(ctx, d, m); diagsbis.HasError() {
		diags = append(diags, diagsbis...)
	}
	details := flattenApimInstanceDetails(res)
	// With several upstreams and no TLS context the platform sends
	// "tlsContexts": null. Only the US control plane has been checked.
	if pco.server_index == 0 {
		if body, err := io.ReadAll(httpr.Body); err != nil {
			log.Printf("[DEBUG] unable to read the body of api instance %s: %s", id, err)
		} else if apimTlsContextsIsExplicitNull(body) {
			details["endpoint_tls_inbound_context"] = []map[string]any{}
		}
	}
	if err := setApimFlexGatewayAttributesToResourceData(d, details); err != nil {
		diags := append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Unable to set API manager's flex gateway instance details attributes",
			Detail:   err.Error(),
		})
		return diags
	}

	d.SetId(id)
	d.Set("env_id", envid)
	d.Set("org_id", orgid)

	return diags
}

// updates the whole apim flex gateway in case of changes
func resourceApimFlexGatewayUpdate(ctx context.Context, d *schema.ResourceData, m any) diag.Diagnostics {
	var diags diag.Diagnostics
	pco := m.(ProviderConfOutput)
	orgid := d.Get("org_id").(string)
	envid := d.Get("env_id").(string)
	apimid := d.Get("id").(string)
	tocreate, toupdate, todelete := calcUpstreamsDiff(d)
	if len(toupdate) > 0 {
		authctx := getApimUpstreamAuthCtx(ctx, &pco)
		bodies := newApimFlexGatewayUpstreamPatchBody(toupdate)
		for i, body := range bodies {
			item := toupdate[i].(map[string]any)
			id := item["id"].(string)
			_, httpr, err := pco.apimupstreamclient.DefaultApi.PatchApimInstanceUpstream(authctx, orgid, envid, apimid, id).UpstreamPatchBody(*body).Execute()
			if err != nil {
				details := errors.New(extractAPIErrorDetail(err, httpr))
				diags = append(diags, diag.Diagnostic{
					Severity: diag.Error,
					Summary:  "Unable to update Flex Gateway upstream " + id + " for instance " + apimid,
					Detail:   details.Error(),
				})
			}
			if httpr != nil {
				defer httpr.Body.Close()
			}
			// an upstream PATCH deploys by itself: going on after a failure can leave a swap half done
			if err != nil {
				break
			}
		}
	}
	if len(tocreate) > 0 && !diags.HasError() {
		authctx := getApimUpstreamAuthCtx(ctx, &pco)
		bodies := newApimFlexGatewayUpstreamPostBody(tocreate)
		for _, body := range bodies {
			_, httpr, err := pco.apimupstreamclient.DefaultApi.PostApimInstanceUpstream(authctx, orgid, envid, apimid).UpstreamPostBody(*body).Execute()
			if err != nil {
				details := errors.New(extractAPIErrorDetail(err, httpr))
				diags = append(diags, diag.Diagnostic{
					Severity: diag.Error,
					Summary:  "Unable to create Flex Gateway upstream " + body.GetLabel() + " for instance " + apimid,
					Detail:   details.Error(),
				})
			}
			if httpr != nil {
				defer httpr.Body.Close()
			}
		}
		// Refresh upstream ids into state so the routing patch body can resolve label -> id for newly-created upstreams (#133).
		if !diags.HasError() {
			if diagsbis := readApimInstanceUpstreamsOnly(ctx, d, m); diagsbis.HasError() {
				diags = append(diags, diagsbis...)
			}
		}
	}
	if !diags.HasError() && d.HasChanges(getApimFlexGatewayUpdatableAttributes()...) {
		body, err := newApimFlexGatewayPatchBody(d)
		if err != nil {
			diags = append(diags, diag.Diagnostic{
				Severity: diag.Error,
				Summary:  "Unable to update Flex Gateway instance " + apimid,
				Detail:   err.Error(),
			})
		} else {
			authctx := getApimAuthCtx(ctx, &pco)
			_, httpr, err := pco.apimclient.DefaultAPI.PatchApimInstance(authctx, orgid, envid, apimid).Body(body).Execute()
			if err != nil {
				details := errors.New(extractAPIErrorDetail(err, httpr))
				diags = append(diags, diag.Diagnostic{
					Severity: diag.Error,
					Summary:  "Unable to update Flex Gateway instance " + apimid,
					Detail:   details.Error(),
				})
			}
			if httpr != nil {
				defer httpr.Body.Close()
			}
		}
	}
	if len(todelete) > 0 && !diags.HasError() {
		authctx := getApimUpstreamAuthCtx(ctx, &pco)
		for _, item_todelete := range todelete {
			item := item_todelete.(map[string]any)
			id := item["id"].(string)
			httpr, err := pco.apimupstreamclient.DefaultApi.DeleteApimInstanceUpstream(authctx, orgid, envid, apimid, id).Execute()
			if err != nil {
				details := errors.New(extractAPIErrorDetail(err, httpr))
				diags = append(diags, diag.Diagnostic{
					Severity: diag.Error,
					Summary:  "Unable to remove Flex Gateway upstream " + id + " for instance " + apimid,
					Detail:   details.Error(),
				})
			}
			if httpr != nil {
				defer httpr.Body.Close()
			}
		}
		// deleting an upstream does not deploy, and the instance PATCH above deployed while it still existed (#220)
		if !diags.HasError() {
			diags = append(diags, resourceApimFlexGatewayRedeploy(ctx, d, m,
				map[string]any{"deployment": newApimFlexGatewayUpdateDeployment(d)},
				" - the removed upstreams stay on the gateway, without traffic, until the next deployment of this instance")...)
		}
	}
	diags = append(diags, resourceApimFlexGatewayRead(ctx, d, m)...)
	return diags
}

// Updates the routing only for the apim flex gateway
func resourceApimFlexGatewayRoutingUpdate(ctx context.Context, d *schema.ResourceData, m any) diag.Diagnostics {
	var diags diag.Diagnostics
	pco := m.(ProviderConfOutput)
	orgid := d.Get("org_id").(string)
	envid := d.Get("env_id").(string)
	id := d.Get("id").(string)
	authctx := getApimAuthCtx(ctx, &pco)

	if _, ok := d.GetOk("routing"); ok {
		body, err := newApimFlexGatewayRoutingPostBody(d) // creating body
		if err != nil {
			return append(diags, diag.Diagnostic{
				Severity: diag.Error,
				Summary:  "unable to update api manager's flex gateway instance " + id + " with routing parameters ",
				Detail:   err.Error(),
			})
		}
		// patch
		_, httpr, err := pco.apimclient.DefaultAPI.PatchApimInstance(authctx, orgid, envid, id).Body(body).Execute()
		if err != nil {
			details := extractAPIErrorDetail(err, httpr)
			diags := append(diags, diag.Diagnostic{
				Severity: diag.Error,
				Summary:  "unable to update api manager's flex gateway instance " + id + " with routing parameters ",
				Detail:   details,
			})
			return diags
		}
		defer httpr.Body.Close()
		d.Set("last_updated", time.Now().Format(time.RFC850))
		return resourceApimFlexGatewayRead(ctx, d, m)
	}

	return diags
}

// deletes the apim flex gateway
func resourceApimFlexGatewayDelete(ctx context.Context, d *schema.ResourceData, m any) diag.Diagnostics {
	var diags diag.Diagnostics
	pco := m.(ProviderConfOutput)
	orgid := d.Get("org_id").(string)
	envid := d.Get("env_id").(string)
	id := d.Get("id").(string)
	authctx := getApimAuthCtx(ctx, &pco)

	httpr, err := pco.apimclient.DefaultAPI.DeleteApimInstance(authctx, orgid, envid, id).Execute()
	if err != nil {
		var details string
		if httpr != nil {
			b, _ := io.ReadAll(httpr.Body)
			details = string(b)
		} else {
			details = err.Error()
		}
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Unable to Delete API Manager's Flex Gateway Instance",
			Detail:   details,
		})
		return diags
	}
	defer httpr.Body.Close()
	// d.SetId("") is automatically called assuming delete returns no errors, but
	// it is added here for explicitness.
	d.SetId("")

	return diags
}

// removes the default upstream that is created upon the creation of a flex gateway instance. it has an empty label.
// the list of upstreams should be updated before calling this function
func resourceApimFlexGatewayDeleteDefaultUpstream(ctx context.Context, d *schema.ResourceData, m any) diag.Diagnostics {
	var diags diag.Diagnostics
	if upstreams, ok := d.GetOk("upstreams"); ok {
		filtered := FilterMapList(upstreams.([]any), func(m map[string]any) bool { return len(m["label"].(string)) == 0 })
		if len(filtered) > 0 {
			item := filtered[0].(map[string]any)
			id := item["id"].(string)
			pco := m.(ProviderConfOutput)
			orgid := d.Get("org_id").(string)
			envid := d.Get("env_id").(string)
			apimid := d.Get("id").(string)
			authctx := getApimUpstreamAuthCtx(ctx, &pco)
			httpr, err := pco.apimupstreamclient.DefaultApi.DeleteApimInstanceUpstream(authctx, orgid, envid, apimid, id).Execute()
			if err != nil {
				var details error
				if httpr != nil {
					b, _ := io.ReadAll(httpr.Body)
					details = errors.New(string(b))
				} else {
					details = err
				}
				diags = append(diags, diag.Diagnostic{
					Severity: diag.Error,
					Summary:  "Unable to delete API flex gateway's upstream " + id + " for instance " + apimid,
					Detail:   details.Error(),
				})
				return diags
			}
			defer httpr.Body.Close()
			return readApimInstanceUpstreamsOnly(ctx, d, m)
		}
	}
	return diags
}

func newApimFlexGatewayPostBody(d *schema.ResourceData) *apim.ApimInstancePostBody {
	body := apim.NewApimInstancePostBody()
	endpoint := newApimFlexGatewayEndpointPostBody(d)
	deployment := newApimFlexGatewayDeploymentPostBody(d)
	spec := newApimFlexGatewaySpecPostBody(d)
	//routing := newApimFlexGatewayRoutingPostBody(d)

	if val, ok := d.GetOk("instance_label"); ok {
		body.SetInstanceLabel(val.(string))
	} else {
		body.SetInstanceLabelNil()
	}
	if val, ok := d.GetOk("description"); ok {
		body.SetDescription(val.(string))
	}
	if val, ok := d.GetOk("provider_id"); ok {
		body.SetProviderId(val.(string))
	}
	body.SetTechnology(FLEX_GATEWAY_TECHNOLOGY)
	body.SetEndpoint(*endpoint)
	body.SetDeployment(*deployment)
	body.SetSpec(*spec)
	//body.SetRouting(routing)

	return body
}

func newApimFlexGatewayEndpointPostBody(d *schema.ResourceData) *apim.EndpointPostBody {
	body := apim.NewEndpointPostBody()

	body.SetIsCloudHubNil()
	if val, ok := d.GetOk("endpoint_uri"); ok {
		body.SetUri(val.(string))
	}
	if val, ok := d.GetOk("endpoint_proxy_uri"); ok {
		body.SetProxyUri(val.(string))
	} else {
		body.SetProxyUriNil()
	}
	if val, ok := d.GetOk("endpoint_proxy_registration_uri"); ok {
		body.SetProxyRegistrationUri(val.(string))
	} else {
		body.SetProxyRegistrationUriNil()
	}
	if val, ok := d.GetOk("endpoint_deployment_type"); ok {
		body.SetDeploymentType(val.(string))
	}
	if _, ok := d.GetOk("endpoint_tls_inbound_context"); ok {
		tlscontext := newApimFlexGatewayEndpointTlsContextPostBody(d)
		body.SetTlsContexts(*tlscontext)
	} else {
		body.SetTlsContextsNil()
	}

	return body
}

// newApimFlexGatewayEndpointPatchBody builds the endpoint part of an instance PATCH.
// Unlike the POST body it never sends "tlsContexts": null, which the platform
// treats as "clear all TLS contexts" (inbound and upstream). tlsContexts is sent
// only when the inbound context is set, or removed (as {"inbound": null}).
func newApimFlexGatewayEndpointPatchBody(d *schema.ResourceData) *apim.EndpointPostBody {
	body := newApimFlexGatewayEndpointPostBody(d)
	if _, ok := d.GetOk("endpoint_tls_inbound_context"); ok {
		body.SetTlsContexts(*newApimFlexGatewayEndpointTlsContextPostBody(d))
	} else if d.HasChange("endpoint_tls_inbound_context") {
		tlscontext := apim.NewEndpointPostBodyTlsContexts()
		tlscontext.SetInboundNil()
		body.SetTlsContexts(*tlscontext)
	} else {
		body.UnsetTlsContexts()
	}
	return body
}

func newApimFlexGatewayEndpointTlsContextPostBody(d *schema.ResourceData) *apim.EndpointPostBodyTlsContexts {
	body := apim.NewEndpointPostBodyTlsContexts()

	if val, ok := d.GetOk("endpoint_tls_inbound_context"); ok {
		set := val.(*schema.Set)
		list := set.List()
		if len(list) > 0 {
			inbound := apim.NewEndpointPostBodyTlsContextsInbound()
			item := list[0].(map[string]any)
			if sgi, ok := item["secret_group_id"]; ok {
				inbound.SetSecretGroupId(sgi.(string))
			}
			if tci, ok := item["tls_context_id"]; ok {
				inbound.SetTlsContextId(tci.(string))
			}
			body.SetInbound(*inbound)
		} else {
			body.SetInboundNil()
		}
	} else {
		body.SetInboundNil()
	}

	return body
}

func newApimFlexGatewayDeploymentPostBody(d *schema.ResourceData) *apim.DeploymentPostBody {
	body := apim.NewDeploymentPostBody()

	if val, ok := d.GetOk("deployment_target_id"); ok {
		body.SetTargetId(val.(string))
	}
	if val, ok := d.GetOk("deployment_target_name"); ok {
		body.SetTargetName(val.(string))
	}
	if val, ok := d.GetOk("deployment_target_name"); ok {
		body.SetTargetName(val.(string))
	}
	if val, ok := d.GetOk("deployment_type"); ok {
		body.SetType(val.(string))
	}
	body.SetEnvironmentId(d.Get("env_id").(string))
	body.SetOverwrite(d.Get("deployment_overwrite").(bool))
	body.SetGatewayVersion(d.Get("deployment_gateway_version").(string))
	body.SetExpectedStatus(d.Get("deployment_expected_status").(string))

	return body
}

func newApimFlexGatewaySpecPostBody(d *schema.ResourceData) *apim.Spec {
	body := apim.NewSpec()

	if val, ok := d.GetOk("asset_group_id"); ok {
		body.SetGroupId(val.(string))
	}
	if val, ok := d.GetOk("asset_id"); ok {
		body.SetAssetId(val.(string))
	}
	if val, ok := d.GetOk("asset_version"); ok {
		body.SetVersion(val.(string))
	}

	return body
}

func newApimFlexGatewayRoutingPostBody(d *schema.ResourceData) (map[string]any, error) {
	upstreams_data := d.Get("upstreams").([]any)
	body := make(map[string]any)
	if routings, ok := d.GetOk("routing"); ok {
		routings_list := routings.([]any)
		routing_elements := make([]map[string]any, len(routings_list))
		for i, routings_item := range routings_list {
			routing_input := routings_item.(map[string]any)
			routing_output := make(map[string]any)
			if val, ok := routing_input["label"]; ok {
				routing_output["label"] = val
			}
			if upstream_input, ok := routing_input["upstreams"]; ok {
				upstream_input_set := upstream_input.(*schema.Set)
				upstream_input_list := upstream_input_set.List()
				upstreams_output := make([]map[string]any, len(upstream_input_list))
				var unresolved []string
				for j, upstream_item := range upstream_input_list {
					record := make(map[string]any)
					upstream := upstream_item.(map[string]any)
					if v, ok := upstream["weight"]; ok {
						record["weight"] = v
					}
					label, _ := upstream["label"].(string)
					if id := apimUpstreamIDByLabel(upstreams_data, label); id != "" {
						record["id"] = id
					} else {
						unresolved = append(unresolved, label)
					}
					upstreams_output[j] = record
				}
				if len(unresolved) > 0 {
					// the upstreams are a set: take the first label, so the message is stable
					return nil, fmt.Errorf("route %q: upstream %q has no id on the platform", routing_input["label"], slices.Min(unresolved))
				}
				routing_output["upstreams"] = upstreams_output
			}
			if val, ok := routing_input["rules"]; ok && val != nil {
				rules := newApimFlexGatewayRoutingRulesPostBody(val.(*schema.Set))
				if len(rules) > 0 {
					routing_output["rules"] = rules
				}
			}
			routing_elements[i] = routing_output
		}
		body["routing"] = routing_elements
	}
	return body, nil
}

// apimUpstreamIDByLabel returns the id of the first upstream with this label, "" when there is none.
func apimUpstreamIDByLabel(upstreams []any, label string) string {
	filtered := FilterMapList(upstreams, func(m map[string]any) bool {
		l, ok := m["label"].(string)
		return ok && l == label
	})
	if len(filtered) == 0 {
		return ""
	}
	id, _ := filtered[0].(map[string]any)["id"].(string)
	return id
}

func newApimFlexGatewayRoutingRulesPostBody(rules *schema.Set) map[string]any {
	body := make(map[string]any)
	if rules.Len() > 0 {
		rules_list := rules.List()
		rules_map := rules_list[0].(map[string]any)
		if val, ok := rules_map["methods"]; ok && val != nil {
			set := val.(*schema.Set)
			body["methods"] = JoinStringInterfaceSlice(set.List(), "|")
		}
		if val, ok := rules_map["host"]; ok && val != nil {
			body["host"] = val.(string)
		}
		if val, ok := rules_map["path"]; ok && val != nil {
			body["path"] = val.(string)
		}
		if val, ok := rules_map["headers"]; ok && val != nil {
			body["headers"] = val.(map[string]any)
		}
	}
	return body
}

func newApimFlexGatewayUpstreamPostBody(upstreams []any) []*apim_upstream.UpstreamPostBody {
	length := len(upstreams)
	if length == 0 {
		return []*apim_upstream.UpstreamPostBody{}
	}
	bodies := make([]*apim_upstream.UpstreamPostBody, length)
	for i, item := range upstreams {
		upstream := item.(map[string]any)
		b := apim_upstream.NewUpstreamPostBody()
		if val, ok := upstream["label"]; ok {
			b.SetLabel(val.(string))
		}
		if val, ok := upstream["uri"]; ok {
			b.SetUri(val.(string))
		}
		if val, ok := upstream["tls_context"]; ok && val != nil {
			set := val.(*schema.Set)
			if set.Len() > 0 {
				tls_context_input := set.List()[0].(map[string]any)
				tlc_body := apim_upstream.NewUpstreamPostBodyTlsContext()
				if v, ok := tls_context_input["secret_group_id"]; ok {
					tlc_body.SetSecretGroupId(v.(string))
				}
				if v, ok := tls_context_input["tls_context_id"]; ok {
					tlc_body.SetTlsContextId(v.(string))
				}
				b.SetTlsContext(*tlc_body)
			} else {
				b.SetTlsContextNil()
			}
		} else {
			b.SetTlsContextNil()
		}
		bodies[i] = b
	}
	return bodies
}

// creates patch body depending on the changes occured on the updatable attributes
func newApimFlexGatewayPatchBody(d *schema.ResourceData) (map[string]any, error) {
	body := make(map[string]any)
	attributes := FilterStrList(getApimFlexGatewayUpdatableAttributes(), func(s string) bool {
		return !strings.HasPrefix(s, "endpoint") && !strings.HasPrefix(s, "deployment") && s != "routing" && s != "upstreams"
	})
	for _, attr := range attributes {
		if d.HasChange(attr) {
			body[strcase.ToLowerCamel(attr)] = apimPatchValue(d.Get(attr))
		}
	}

	if d.HasChanges(getApimFlexGatewayEndpointUpdatableAttributes()...) {
		endpoint_map, _ := newApimFlexGatewayEndpointPatchBody(d).ToMap()
		body["endpoint"] = endpoint_map
	}
	body["deployment"] = newApimFlexGatewayUpdateDeployment(d)
	routing, err := newApimFlexGatewayRoutingPatchBody(d)
	if err != nil {
		return nil, err
	}
	maps.Copy(body, routing)
	return body, nil
}

// newApimFlexGatewayUpdateDeployment is the deployment block of every PATCH sent by Update.
// The gateway version is Computed, so d.Get echoes state when the configuration leaves it
// unset or empty. Send it empty then, so the instance is not held on an old version.
func newApimFlexGatewayUpdateDeployment(d *schema.ResourceData) map[string]any {
	deployment := newApimFlexGatewayDeploymentPostBody(d)
	raw := d.GetRawConfig()
	if !attrsSetInRawConfig(raw, "deployment_gateway_version")["deployment_gateway_version"] ||
		raw.GetAttr("deployment_gateway_version").AsString() == "" {
		deployment.SetGatewayVersion("")
	}
	deployment_map, _ := deployment.ToMap()
	return deployment_map
}

// returns a routing patch body depending on if there's changes
func newApimFlexGatewayRoutingPatchBody(d *schema.ResourceData) (map[string]any, error) {
	// the platform routes by upstream id, so an upstream change needs the routing again (#224)
	if d.HasChanges("routing", "upstreams") {
		return newApimFlexGatewayRoutingPostBody(d)
	}
	return map[string]any{}, nil
}

func newApimFlexGatewayUpstreamPatchBody(upstreams []any) []*apim_upstream.UpstreamPatchBody {
	if len(upstreams) == 0 {
		return []*apim_upstream.UpstreamPatchBody{}
	}
	bodies := make([]*apim_upstream.UpstreamPatchBody, len(upstreams))
	for i, item := range upstreams {
		upstream := item.(map[string]any)
		bodies[i] = apim_upstream.NewUpstreamPatchBody()
		if val, ok := upstream["label"]; ok {
			bodies[i].SetLabel(val.(string))
		}
		if val, ok := upstream["uri"]; ok {
			bodies[i].SetUri(val.(string))
		}
		if val, ok := upstream["tls_context"]; ok && val != nil {
			set := val.(*schema.Set)
			if set.Len() > 0 {
				tlscontextinput := set.List()[0].(map[string]any)
				tlcbody := apim_upstream.NewUpstreamPostBodyTlsContext()
				if v, ok := tlscontextinput["secret_group_id"]; ok {
					tlcbody.SetSecretGroupId(v.(string))
				}
				if v, ok := tlscontextinput["tls_context_id"]; ok {
					tlcbody.SetTlsContextId(v.(string))
				}
				bodies[i].SetTlsContext(*tlcbody)
			} else {
				bodies[i].SetTlsContextNil()
			}
		} else {
			bodies[i].SetTlsContextNil()
		}
	}
	return bodies
}

func decomposeApimFlexGatewayId(d *schema.ResourceData) (string, string, string, diag.Diagnostics) {
	var diags diag.Diagnostics
	s := DecomposeResourceId(d.Id())
	if len(s) != 3 {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "Invalid APIM Flex Gateway ID format",
			Detail:   fmt.Sprintf("Expected ORG_ID/ENV_ID/INSTANCE_ID, got %s", d.Id()),
		})
		return "", "", "", diags
	}
	return s[0], s[1], s[2], diags
}

func setApimFlexGatewayAttributesToResourceData(d *schema.ResourceData, data map[string]any) error {
	attributes := getApimInstanceDetailsAttributes()
	if data != nil {
		for _, attr := range attributes {
			if val, ok := data[attr]; ok {
				if attr == "routing" {
					result, err := mergeRoutingDetails2ResourceData(d, val.([]map[string]any))
					if err != nil {
						return err
					}
					if err := d.Set(attr, result); err != nil {
						return fmt.Errorf("unable to set flex gateway instance attribute %s\n details: %s", attr, err)
					}
					continue
				}
				if err := d.Set(attr, val); err != nil {
					return fmt.Errorf("unable to set api manager instance attribute %s\n details: %s", attr, err)
				}
			}
		}
	}
	return nil
}

// merge the given routing data coming from remote read operation with existing resource data for the case of routing.
func mergeRoutingDetails2ResourceData(d *schema.ResourceData, data []map[string]any) ([]map[string]any, error) {
	// the upstreams reference
	var upstreams_ref []any
	if val, ok := d.GetOk("upstreams"); ok {
		upstreams_ref = val.([]any)
	}
	//Merging routing-details (coming from remote) with resourceData in a new list
	result := make([]map[string]any, len(data))
	for i, rdetails := range data {
		rdetails_upstreams := rdetails["upstreams"].([]map[string]any)
		label := rdetails["label"]
		rupstream_result := make([]map[string]any, 0)
		for _, rdetails_upstream := range rdetails_upstreams {
			// a route upstream without an id cannot be matched with a declared upstream
			id, _ := rdetails_upstream["id"].(string)
			if id == "" {
				continue
			}
			clone := maps.Clone(rdetails_upstream)
			filtered := FilterMapList(upstreams_ref, func(m map[string]any) bool {
				ref, _ := m["id"].(string)
				return ref == id
			})
			if len(filtered) > 0 {
				u := filtered[0].(map[string]any)
				clone["label"], _ = u["label"].(string)
				rupstream_result = append(rupstream_result, clone)
			}
		}
		result[i] = map[string]any{
			"label":     label,
			"upstreams": rupstream_result,
		}
		if rules, ok := rdetails["rules"]; ok {
			result[i]["rules"] = rules
		}
	}
	return result, nil
}

// validates if routing have a declared upstream
func validateRoutingUpstreams(d *schema.ResourceDiff) error {
	var upstreams []any
	var routings []any
	weight_limit := 100
	if val, ok := d.GetOk("upstreams"); ok {
		upstreams = val.([]any)
	}
	if val, ok := d.GetOk("routing"); ok {
		routings = val.([]any)
	} else {
		return nil
	}
	for _, routing_item := range routings {
		ritem := routing_item.(map[string]any)
		label := ritem["label"]
		if rupstreams, ok := ritem["upstreams"]; ok {
			set := rupstreams.(*schema.Set)
			rupstream_list := set.List()
			weight_total := 0
			for _, rupstream_item := range rupstream_list {
				upitem := rupstream_item.(map[string]any)
				if val, ok := upitem["label"]; ok {
					filtered := FilterMapList(upstreams, func(m map[string]any) bool { return val.(string) == m["label"].(string) })
					if len(filtered) == 0 {
						return fmt.Errorf("could not find upstream with label %s for routing %s in your list of upstreams", val.(string), label.(string))
					}
				} else {
					return fmt.Errorf("routings label is mandatory ")
				}
				weight_total = weight_total + upitem["weight"].(int)
			}
			if weight_total > weight_limit {
				return fmt.Errorf("routing upstreams weight should add-up to %d. The routing \"%s\" upstreams weight sum exceeds %d", weight_limit, label.(string), weight_limit)
			}
			if weight_total < weight_limit {
				return fmt.Errorf("routing upstreams weight should add-up to %d. The routing \"%s\" upstreams weight sum is below %d", weight_limit, label.(string), weight_limit)
			}
		}
	}
	return nil
}

func getApimFlexGatewayUpdatableAttributes() []string {
	attributes := [...]string{
		"instance_label", "description", "tags", "provider_id", "asset_version",
		"deprecated", "endpoint_proxy_uri",
		"endpoint_proxy_registration_uri", "endpoint_deployment_type",
		"endpoint_tls_inbound_context", "deployment_gateway_version",
		"deployment_target_id", "deployment_target_name", "deployment_expected_status",
		"deployment_type", "deployment_overwrite",
		"routing", "upstreams",
	}
	return attributes[:]
}

// returns the updatable attributes that belong to the endpoint block
func getApimFlexGatewayEndpointUpdatableAttributes() []string {
	return FilterStrList(getApimFlexGatewayUpdatableAttributes(), func(s string) bool {
		return strings.HasPrefix(s, "endpoint")
	})
}

// calculates the difference between old and new upstreams declaration if any
// returns list of upstreams to be created, another list of upstreams to be updated and a list of upstreams to be deleted.
func calcUpstreamsDiff(d *schema.ResourceData) ([]any, []any, []any) {
	toupdate := make([]any, 0)
	todelete := make([]any, 0)
	tocreate := make([]any, 0)
	if d.HasChange("upstreams") {
		old_upstreams, new_upstreams := d.GetChange("upstreams")
		old_upstreams_list := old_upstreams.([]any)
		new_upstreams_list := new_upstreams.([]any)
		for _, new_upstream := range new_upstreams_list {
			new := new_upstream.(map[string]any)
			// the SDK fills id with "" for a block that does not exist yet
			if id, ok := new["id"].(string); ok && id != "" {
				filtered := FilterMapList(old_upstreams_list, func(m map[string]any) bool { return id == m["id"].(string) })
				if len(filtered) > 0 {
					old_match := filtered[0].(map[string]any)
					if !isUpstreamsEqual(new, old_match) {
						toupdate = append(toupdate, new)
					}
				}
			} else {
				tocreate = append(tocreate, new)
			}
		}
		for _, old_upstream := range old_upstreams_list {
			old := old_upstream.(map[string]any)
			// an old entry without id has nothing to delete on the platform
			if oldid, ok := old["id"].(string); !ok || oldid == "" {
				continue
			}
			filtered := FilterMapList(new_upstreams_list, func(m map[string]any) bool {
				if id, ok := m["id"].(string); ok && id != "" {
					return old["id"] == id
				}
				return false
			})
			if len(filtered) == 0 {
				todelete = append(todelete, old)
			}
		}
	}
	return tocreate, toupdate, todelete
}

// returns true if the given upstreams are equal
func isUpstreamsEqual(a, b map[string]any) bool {
	attributes := [...]string{
		"id", "label", "uri", "tls_context",
	}
	for _, attr := range attributes {
		if attr == "tls_context" {
			if !isUpstreamTlsContextEqual(a[attr].(*schema.Set), b[attr].(*schema.Set)) {
				return false
			}
		} else {
			if a[attr].(string) != b[attr].(string) {
				return false
			}
		}
	}
	return true
}

// returns true if given upstream tls-contexts are equal
func isUpstreamTlsContextEqual(a *schema.Set, b *schema.Set) bool {
	if a.Len() != b.Len() {
		return false
	}
	if a.Len() == 0 && b.Len() == 0 {
		return true
	}
	attributes := [...]string{
		"secret_group_id", "tls_context_id",
	}
	a_list := a.List()
	b_list := b.List()
	a_item := a_list[0].(map[string]any)
	b_item := b_list[0].(map[string]any)
	for _, attr := range attributes {
		if a_item[attr].(string) != b_item[attr].(string) {
			return false
		}
	}

	return true
}

/*
 * Returns authentication context (includes authorization header)
 */
func getFlexGatewayAuthCtx(ctx context.Context, pco *ProviderConfOutput) context.Context {
	tmp := context.WithValue(ctx, flexgateway.ContextAccessToken, pco.access_token)
	return context.WithValue(tmp, flexgateway.ContextServerIndex, pco.server_index)
}

// returns the minimal patch body that makes the platform deploy the instance again: the deployment block only, never endpoint (#203)
func newApimFlexGatewayRedeployBody(d *schema.ResourceData) map[string]any {
	deployment_map, _ := newApimFlexGatewayDeploymentPostBody(d).ToMap()
	return map[string]any{"deployment": deployment_map}
}

// redeploys the flex gateway instance with body. Failure is a warning only, with hint after the API error: in
// Create an error would taint the resource and force its replacement, and in Update the change is already saved.
func resourceApimFlexGatewayRedeploy(ctx context.Context, d *schema.ResourceData, m any, body map[string]any, hint string) diag.Diagnostics {
	var diags diag.Diagnostics
	pco := m.(ProviderConfOutput)
	orgid := d.Get("org_id").(string)
	envid := d.Get("env_id").(string)
	id := d.Get("id").(string)
	authctx := getApimAuthCtx(ctx, &pco)
	_, httpr, err := pco.apimclient.DefaultAPI.PatchApimInstance(authctx, orgid, envid, id).Body(body).Execute()
	if err != nil {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Warning,
			Summary:  "Unable to redeploy Flex Gateway instance " + id,
			Detail:   extractAPIErrorDetail(err, httpr) + hint,
		})
	}
	if httpr != nil {
		defer httpr.Body.Close()
	}
	return diags
}
