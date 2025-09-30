package cmd

import (
	"fmt"
	"github.com/bufbuild/connect-go"
	api "github.com/jsiebens/ionscale/pkg/gen/ionscale/v1"
	"github.com/rodaine/table"
	"github.com/spf13/cobra"
	str2dur "github.com/xhit/go-str2duration/v2"
	"google.golang.org/protobuf/types/known/durationpb"
	"time"
)

func apikeysCommand() *cobra.Command {
	command := &cobra.Command{
		Use:     "api-keys",
		Aliases: []string{"api-key"},
		Short:   "Manage ionscale api keys",
	}

	command.AddCommand(createApikeysCommand())
	command.AddCommand(deleteApiKeyCommand())
	command.AddCommand(listApikeysCommand())

	return command
}

func createApikeysCommand() *cobra.Command {
	command, tc := prepareCommand(true, &cobra.Command{
		Use:          "create",
		Short:        "Creates a new api key in the specified tailnet",
		SilenceUsage: true,
	})

	var expiry string
	var allowTailscaleApi bool
	var allowServiceApi bool
	var readonly bool

	command.Flags().StringVar(&expiry, "expiry", "180d", "Human-readable expiration of the key")
	command.Flags().BoolVar(&allowTailscaleApi, "allow-tailscale-api", false, "When enabled, access via the tailnet api is allowed.")
	command.Flags().BoolVar(&allowServiceApi, "allow-service-api", false, "When enabled, access via the ionscale service api is allowed.")
	command.Flags().BoolVar(&readonly, "readonly", false, "When enabled, only readonly access is allowed.")

	command.RunE = func(cmd *cobra.Command, args []string) error {
		var expiryDur *durationpb.Duration

		if expiry != "" && expiry != "none" {
			duration, err := str2dur.ParseDuration(expiry)
			if err != nil {
				return err
			}
			expiryDur = durationpb.New(duration)
		}

		req := &api.CreateApiKeyRequest{
			TailnetId:         tc.TailnetID(),
			Expiry:            expiryDur,
			AllowTailscaleApi: allowTailscaleApi,
			AllowServiceApi:   allowServiceApi,
			Readonly:          readonly,
		}
		resp, err := tc.Client().CreateApiKey(cmd.Context(), connect.NewRequest(req))

		if err != nil {
			return err
		}

		fmt.Println("")
		fmt.Println("Generated new api key")
		fmt.Println("Be sure to copy your new key below. It won't be shown in full again.")
		fmt.Println("")
		fmt.Printf("  %s\n", resp.Msg.Token)
		fmt.Println("")

		return nil
	}

	return command
}

func deleteApiKeyCommand() *cobra.Command {
	command, tc := prepareCommand(false, &cobra.Command{
		Use:          "delete",
		Short:        "Delete a specified api key",
		SilenceUsage: true,
	})

	var apiKeyId uint64

	command.Flags().Uint64Var(&apiKeyId, "id", 0, "Api Key ID")

	command.RunE = func(cmd *cobra.Command, args []string) error {
		req := api.DeleteApiKeyRequest{ApiKeyId: apiKeyId}
		if _, err := tc.Client().DeleteApiKey(cmd.Context(), connect.NewRequest(&req)); err != nil {
			return err
		}

		fmt.Println("Api key deleted.")

		return nil
	}

	return command
}

func listApikeysCommand() *cobra.Command {
	command, tc := prepareCommand(true, &cobra.Command{
		Use:          "list",
		Short:        "List all api keys for a given tailnet",
		SilenceUsage: true,
	})

	command.RunE = func(cmd *cobra.Command, args []string) error {
		req := &api.ListApiKeysRequest{TailnetId: tc.TailnetID()}
		resp, err := tc.Client().ListApiKeys(cmd.Context(), connect.NewRequest(req))

		if err != nil {
			return err
		}

		printApiKeyTable(resp.Msg.ApiKeys...)

		return nil
	}

	return command
}

func printApiKeyTable(apiKeys ...*api.ApiKey) {
	tbl := table.New("ID", "KEY", "USER", "EXPIRED", "EXPIRES_AT", "TAILSCALE", "IONSCALE", "READONLY")
	for _, apiKey := range apiKeys {
		addApiKeyToTable(tbl, apiKey)
	}
	tbl.Print()
}

func addApiKeyToTable(tbl table.Table, apiKey *api.ApiKey) {
	var expired = false
	var expiresAt = "never"
	if apiKey.ExpiresAt != nil {
		expiresAt = apiKey.ExpiresAt.AsTime().Local().Format("2006-01-02 15:04:05")
		expired = time.Now().After(apiKey.ExpiresAt.AsTime())
	}
	tbl.AddRow(apiKey.Id, fmt.Sprintf("%s...", apiKey.Key), apiKey.User.Name, expired, expiresAt, apiKey.AllowTailscaleApi, apiKey.AllowServiceApi, apiKey.Readonly)
}
