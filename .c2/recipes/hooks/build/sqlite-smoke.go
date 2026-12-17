package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/colony-2/jobdb/pkg/jobdb"
	"github.com/colony-2/jobdb/pkg/jobdb/runtime/remote"
	pb "github.com/colony-2/jobdb/pkg/jobdb/secrets/plugin/proto/v1"
	"github.com/golang-jwt/jwt/v5"
	"github.com/hashicorp/go-plugin"
	"google.golang.org/grpc"
)

const registered = "github.com/colony-2/registered-cell"
const other = "github.com/colony-2/metadata-cell"
const cellName = "registered-cell"
const baseToken = "gitvend_base_token"
const cellToken = "gitvend_cell_token"
const wireSecret = "smoke_v1_cell"

type probe struct {
	plugin.NetRPCUnsupportedPlugin
	pb.UnimplementedSecretProviderServer
}

func (p *probe) GRPCServer(_ *plugin.GRPCBroker, server *grpc.Server) error {
	pb.RegisterSecretProviderServer(server, p)
	return nil
}

func (p *probe) GRPCClient(context.Context, *plugin.GRPCBroker, *grpc.ClientConn) (interface{}, error) {
	return nil, fmt.Errorf("server only")
}

type observation struct {
	ID, Name, Repo string
	Metadata       json.RawMessage
}

func (p *probe) ResolveSecrets(_ context.Context, req *pb.ResolveRequest) (*pb.ResolveReply, error) {
	for _, name := range req.GetNames() {
		if name == wireSecret {
			cell := req.GetLease().GetCell()
			value := string(must(json.Marshal(observation{cell.GetCellId(), cell.GetName(), cell.GetRepo(), req.GetAppMetadataJson()})))
			return &pb.ResolveReply{Outcome: &pb.ResolveReply_Result{Result: &pb.ResolveResult{Secrets: map[string]*pb.SecretValue{wireSecret: {Value: &value}}}}}, nil
		}
	}
	return &pb.ResolveReply{Outcome: &pb.ResolveReply_Result{Result: &pb.ResolveResult{}}}, nil
}

func must[T any](value T, err error) T {
	if err != nil {
		log.Fatal("local smoke operation failed")
	}
	return value
}

func check(condition bool, message string) {
	if !condition {
		log.Fatal(message)
	}
}

func main() {
	if len(os.Args) == 1 {
		plugin.Serve(&plugin.ServeConfig{
			HandshakeConfig:  plugin.HandshakeConfig{MagicCookieKey: "JOBDB_SECRET_PLUGIN", MagicCookieValue: "jobdb-secret-provider"},
			VersionedPlugins: map[int]plugin.PluginSet{1: {"secret_provider": &probe{}}},
			GRPCServer:       plugin.DefaultGRPCServer,
		})
		return
	}
	if os.Args[1] == "keygen" {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		check(err == nil, "could not generate key")
		key := must(x509.MarshalPKCS8PrivateKey(privateKey))
		check(os.WriteFile(filepath.Join(os.Args[2], "signing.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600) == nil, "could not write private key")
		check(os.WriteFile(filepath.Join(os.Args[2], "signing.pub"), publicKey, 0600) == nil, "could not write public key")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client := must(remote.New(os.Args[2], &http.Client{}))
	if os.Args[1] == "project" {
		fmt.Println(must(client.CreateProject(ctx, jobdb.CreateProjectRequest{Name: "gitvend-smoke", RequestID: "3edf8c7c-1909-42e8-b7a2-60307e180766"})).Project.ID)
		return
	}
	publicKey := ed25519.PublicKey(must(os.ReadFile(os.Args[3])))
	tenant := os.Args[4]
	cell := must(client.CreateCell(ctx, jobdb.CreateCellRequest{TenantID: tenant, Name: cellName, Repo: registered}))
	check(cell.ID != "" && cell.Name == cellName && cell.Repo == registered, "cell registration did not return expected ID/name/repo")
	fmt.Printf("Registered cell: id=%s name=%s repo=%s\n", cell.ID, cell.Name, cell.Repo)
	metadata := map[string]any{"repo": other, "repository": other, "cellRepo": other, "lease": map[string]any{
		"cell": map[string]any{"cellId": "untrusted", "cell": "metadata-cell", "cellRepo": other},
	}}
	job := must(client.SubmitJob(ctx, jobdb.SubmitJobRequest{Job: jobdb.SubmitJob{
		TenantId: tenant, JobType: "smoke", Cell: cellName,
		Data: jobdb.NewTaskDataOrPanic(1), Metadata: must(json.Marshal(metadata)),
	}}))
	check(job.CellID == cell.ID, "submitted job owning cell ID differs from registration")
	fmt.Printf("Conflicting job metadata: job=%s repo=%s\n", job.JobKey.JobId, other)
	lease := must(client.GetJobLease(ctx, jobdb.GetJobLeaseRequest{JobKey: job.JobKey, WorkerID: "smoke-worker", Routes: []jobdb.Route{{JobType: "smoke"}}, LeaseDuration: time.Minute}))
	check(lease != nil, "lease not granted")
	result := must(lease.ResolveSecrets(ctx, []string{baseToken, cellToken, wireSecret}))
	check(len(result.Secrets) == 3, "expected both Gitvend tokens and the v1 observation")
	var got observation
	check(json.Unmarshal([]byte(result.Secrets[wireSecret].Value), &got) == nil, "could not decode wire probe response")
	check(got.ID == cell.ID && got.Name == cell.Name && got.Repo == cell.Repo, "raw protocol-v1 lease.cell did not match registry")
	var observedMetadata map[string]any
	check(json.Unmarshal(got.Metadata, &observedMetadata) == nil && reflect.DeepEqual(observedMetadata, metadata), "probe did not observe conflicting metadata")
	fmt.Printf("PASS raw protocol v1: lease.cell={cell_id:%s name:%s repo:%s}; conflicting app metadata observed separately\n", got.ID, got.Name, got.Repo)
	for name, expected := range map[string][]string{
		baseToken: {"github.com/*:r"},
		cellToken: {"github.com/*:r", registered + ":rwc"},
	} {
		var claims struct {
			jwt.RegisteredClaims
			Grant struct {
				Version     int      `json:"v"`
				Permissions []string `json:"permissions"`
			} `json:"grant"`
		}
		value := result.Secrets[name]
		check(value.ProviderID == "gitvend", "unexpected provider for "+name)
		token, err := jwt.ParseWithClaims(value.Value, &claims, func(token *jwt.Token) (interface{}, error) {
			return publicKey, nil
		}, jwt.WithValidMethods([]string{"EdDSA"}), jwt.WithIssuer("jobdb"), jwt.WithAudience("gitvend"), jwt.WithExpirationRequired())
		check(err == nil && token.Valid && token.Header["typ"] == "gitvend+jwt" && token.Header["kid"] == "jobdb", "invalid signed "+name)
		check(value.LeaseBound && value.ExpiresAt != nil && claims.ExpiresAt.Time.Equal(*value.ExpiresAt), "token is not lease-bound: "+name)
		check(claims.Grant.Version == 1 && reflect.DeepEqual(claims.Grant.Permissions, expected), "unexpected exact permissions in "+name)
		fmt.Printf("PASS signature and exact grants: %s %q\n", name, claims.Grant.Permissions)
	}
}
